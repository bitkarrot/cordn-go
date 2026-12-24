package interop

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/bitkarrot/cordn-go/internal/contextvm"
	cordnruntime "github.com/bitkarrot/cordn-go/runtime"
	"github.com/nbd-wtf/go-nostr"
)

func TestEncryptedCordnClient(t *testing.T) {
	dir := os.Getenv("CORDN_CLIENT_DIR")
	if dir == "" {
		t.Skip("run ./interop/run.sh to stage the pinned TypeScript client")
	}
	secret := nostr.GeneratePrivateKey()
	pub, err := nostr.GetPublicKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	r, url := newRelay(t, pub, secret)
	databasePath := filepath.Join(t.TempDir(), "coordinator.db")
	run := func(phase string) *peer {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 22*time.Second)
		defer cancel()
		config := cordnruntime.DefaultConfig()
		config.ServerPrivateKey = secret
		config.RelayURLs = []string{url}
		config.Storage.SQLitePath = databasePath
		config.Storage.Synchronous = "FULL"
		config.ContextVM.StreamCloseFrame = "end"
		runtime, err := cordnruntime.NewEmbedded(config)
		if err != nil {
			t.Fatal(err)
		}
		defer runtime.Close()
		if err := runtime.StartAndWaitReady(ctx); err != nil {
			t.Fatal(err)
		}
		p := &peer{runtime: runtime}
		client, err := os.Open("client.mjs")
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		cmd := exec.CommandContext(ctx, "node", "--input-type=module", "-", url, pub, phase)
		cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr = dir, client, os.Stdout, os.Stderr
		done := make(chan error, 1)
		go func() { done <- cmd.Run() }()
		for {
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("TS client %s: %v", phase, err)
				}
				deadline := time.Now().Add(time.Second)
				for p.activeStreamCount() != 0 && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				return p
			case err := <-runtime.RelayErrors():
				t.Fatalf("relay supervisor: %v: %v", err, err.Unwrap())
			case err := <-runtime.ContextVMErrors():
				t.Fatalf("ContextVM stream: %v", err)
			case err := <-runtime.Errors():
				t.Fatalf("runtime cleanup: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
	}
	p := run("exchange")
	cvmStats := p.runtime.ContextVMStats()
	r.Lock()
	publishCaller, messageCaller := r.publishCaller, r.messageCaller
	r.Unlock()
	if cvmStats.DuplicateEvents < 4 || cvmStats.AbortedStreams != 3 || p.activeStreamCount() != 0 ||
		cvmStats.OutboundTransferStarts != 1 || cvmStats.OutboundTransferChunks < 2 ||
		cvmStats.OutboundTransferEnds != 1 ||
		cvmStats.InboundTransferStarts != 1 || cvmStats.InboundTransferChunks < 2 ||
		cvmStats.InboundTransfersFinished != 1 || p.runtime.ActiveTransfers() != 0 ||
		publishCaller == "" || messageCaller == "" || publishCaller == messageCaller {
		t.Fatalf("duplicates=%d aborts=%d active=%d transfer=%d/%d/%d caller separation failed",
			cvmStats.DuplicateEvents, cvmStats.AbortedStreams, p.activeStreamCount(), cvmStats.OutboundTransferStarts,
			cvmStats.OutboundTransferChunks, cvmStats.OutboundTransferEnds)
	}

	// A stored cancellation published while offline must not poison startup.
	cancel := nostr.Event{
		CreatedAt: nostr.Now(), Kind: contextvm.RPC, Tags: nostr.Tags{{"p", pub}},
		Content: `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`,
	}
	if err := cancel.Sign(nostr.GeneratePrivateKey()); err != nil {
		t.Fatal(err)
	}
	stale, err := contextvm.Wrap(cancel, pub, contextvm.Stored)
	if err != nil {
		t.Fatal(err)
	}
	r.Lock()
	r.stored = append(r.stored, stale)
	r.Unlock()
	restarted := run("restart")
	r.Lock()
	replayedStored := r.replayedStored
	clientEvents, serverEvents := r.requests, r.replies
	r.Unlock()
	if restarted.runtime.PublicKey() != pub || replayedStored != 1 {
		t.Fatal("expected one replayed cancellation")
	}
	if clientEvents == 0 || serverEvents == 0 {
		t.Fatal("missing relay traffic")
	}
	t.Logf("wire: kind 21059 only, %d client and %d server events; %d duplicates ignored; %d streams aborted; oversized response chunks=%d inbound chunks=%d reassembled=%d; 1 stored cancellation replayed",
		clientEvents, serverEvents, cvmStats.DuplicateEvents, cvmStats.AbortedStreams, cvmStats.OutboundTransferChunks,
		cvmStats.InboundTransferChunks, cvmStats.InboundTransfersFinished)
}
