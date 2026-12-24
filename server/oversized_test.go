package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bitkarrot/cordn-go/internal/contextvm"
	"github.com/nbd-wtf/go-nostr"
)

func makeOversizedFrameEvent(
	t *testing.T,
	serverPubkey string,
	clientSecret string,
	token string,
	progress int,
	frame map[string]any,
	supportTag bool,
) nostr.Event {
	t.Helper()
	params := map[string]any{
		"progressToken": token,
		"progress":      progress,
		"cvm":           frame,
	}
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "method": "notifications/progress", "params": params,
	})
	if err != nil {
		t.Fatal(err)
	}
	clientPubkey, err := nostr.GetPublicKey(clientSecret)
	if err != nil {
		t.Fatal(err)
	}
	tags := nostr.Tags{{"p", serverPubkey}}
	if supportTag {
		tags = append(tags, nostr.Tag{"support_oversized_transfer"})
	}
	inner := nostr.Event{
		PubKey: clientPubkey, CreatedAt: nostr.Now(), Kind: contextvm.RPC,
		Tags: tags, Content: string(body),
	}
	if err := inner.Sign(clientSecret); err != nil {
		t.Fatal(err)
	}
	outer, err := contextvm.Wrap(inner, serverPubkey, contextvm.Ephemeral)
	if err != nil {
		t.Fatal(err)
	}
	return outer
}

func oversizedStartFrame(payload []byte, chunks int, digest string) map[string]any {
	return map[string]any{
		"type": "oversized-transfer", "frameType": "start", "completionMode": "render",
		"digest": digest, "totalBytes": len(payload), "totalChunks": chunks,
	}
}

func oversizedChunkFrame(data string) map[string]any {
	return map[string]any{"type": "oversized-transfer", "frameType": "chunk", "data": data}
}

func oversizedEndFrame() map[string]any {
	return map[string]any{"type": "oversized-transfer", "frameType": "end"}
}

func oversizedDigest(payload []byte) string {
	digest := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func openTransferEvent(t *testing.T, outer nostr.Event, clientSecret string) contextVMRequest {
	t.Helper()
	inner, err := contextvm.Open(outer, clientSecret)
	if err != nil {
		t.Fatal(err)
	}
	var message contextVMRequest
	if err := json.Unmarshal([]byte(inner.Content), &message); err != nil {
		t.Fatal(err)
	}
	return message
}

func TestContextVMReassemblesCEP22WithAcceptAndOutOfOrderChunks(t *testing.T) {
	options := ContextVMOptions{Capabilities: ContextVMCapabilities{OversizedTransfer: true}}
	cvm, publisher, serverPubkey, _, clientSecret := newContextVMTestServer(t, options, ServerInfo{})
	payload := []byte(`{"jsonrpc":"2.0","id":"large","method":"ping"}`)
	digest := oversizedDigest(payload)
	chunks := []string{
		string(payload[:12]),
		string(payload[12:29]),
		string(payload[29:]),
	}

	start := makeOversizedFrameEvent(t, serverPubkey, clientSecret, "upload-1", 1,
		oversizedStartFrame(payload, len(chunks), digest), false)
	if result, err := cvm.HandleEvent(context.Background(), start); err != nil || result.Response != nil {
		t.Fatalf("start frame: %+v %v", result, err)
	}
	if cvm.ActiveTransfers() != 1 {
		t.Fatalf("active transfer count after start: %d", cvm.ActiveTransfers())
	}
	events := publisher.snapshot()
	if len(events) != 1 {
		t.Fatalf("expected an accept frame, got %d published events", len(events))
	}
	accept := openTransferEvent(t, events[0], clientSecret)
	if accept.Method != "notifications/progress" || accept.Params.CVM.Type != "oversized-transfer" ||
		accept.Params.CVM.FrameType != "accept" || accept.Params.Progress != 2 {
		t.Fatalf("unexpected CEP-22 accept: %+v", accept)
	}

	for _, chunk := range []struct {
		progress int
		index    int
	}{{3, 0}, {5, 2}, {4, 1}} {
		event := makeOversizedFrameEvent(t, serverPubkey, clientSecret, "upload-1", chunk.progress,
			oversizedChunkFrame(chunks[chunk.index]), false)
		if _, err := cvm.HandleEvent(context.Background(), event); err != nil {
			t.Fatalf("chunk at progress %d: %v", chunk.progress, err)
		}
	}
	end := makeOversizedFrameEvent(t, serverPubkey, clientSecret, "upload-1", 6, oversizedEndFrame(), false)
	result, err := cvm.HandleEvent(context.Background(), end)
	if err != nil || result.Response == nil || result.Response.Error != nil {
		t.Fatalf("end/reassembled request: %+v %v", result, err)
	}
	if cvm.ActiveTransfers() != 0 || cvm.Stats().InboundTransfersFinished != 1 {
		t.Fatalf("transfer was not released after completion: active=%d stats=%+v",
			cvm.ActiveTransfers(), cvm.Stats())
	}
}

func TestContextVMReassemblesCEP22WithoutRedundantAccept(t *testing.T) {
	options := ContextVMOptions{Capabilities: ContextVMCapabilities{OversizedTransfer: true}}
	cvm, publisher, serverPubkey, serverSecret, clientSecret := newContextVMTestServer(t, options, ServerInfo{})
	hello := makeEncryptedRequest(t, serverPubkey, clientSecret, contextvm.Ephemeral,
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
	inner, err := contextvm.Open(hello, serverSecret)
	if err != nil {
		t.Fatal(err)
	}
	inner.Tags = append(inner.Tags, nostr.Tag{"support_oversized_transfer"})
	if err := inner.Sign(clientSecret); err != nil {
		t.Fatal(err)
	}
	hello, err = contextvm.Wrap(inner, serverPubkey, contextvm.Ephemeral)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cvm.HandleEvent(context.Background(), hello); err != nil {
		t.Fatal(err)
	}

	payload := []byte(`{"jsonrpc":"2.0","id":"large","method":"ping"}`)
	pieces := []string{string(payload[:17]), string(payload[17:])}
	start := makeOversizedFrameEvent(t, serverPubkey, clientSecret, "upload-2", 1,
		oversizedStartFrame(payload, len(pieces), oversizedDigest(payload)), false)
	if _, err := cvm.HandleEvent(context.Background(), start); err != nil {
		t.Fatal(err)
	}
	for index, piece := range pieces {
		event := makeOversizedFrameEvent(t, serverPubkey, clientSecret, "upload-2", index+2,
			oversizedChunkFrame(piece), false)
		if _, err := cvm.HandleEvent(context.Background(), event); err != nil {
			t.Fatal(err)
		}
	}
	end := makeOversizedFrameEvent(t, serverPubkey, clientSecret, "upload-2", 4, oversizedEndFrame(), false)
	if result, err := cvm.HandleEvent(context.Background(), end); err != nil || result.Response == nil {
		t.Fatalf("end/reassembled request: %+v %v", result, err)
	}
	if got := len(publisher.snapshot()); got != 2 {
		t.Fatalf("capability was not remembered; expected only ping replies, got %d events", got)
	}
}

func TestContextVMRejectsCEP22CrossCallerAndMalformedFrames(t *testing.T) {
	options := ContextVMOptions{
		Capabilities:      ContextVMCapabilities{OversizedTransfer: true},
		OversizedTransfer: OversizedTransferPolicy{MaxOutOfOrderWindow: 1},
	}
	cvm, _, serverPubkey, _, clientSecret := newContextVMTestServer(t, options, ServerInfo{})
	payload := []byte(`{"jsonrpc":"2.0","id":3,"method":"ping"}`)
	start := makeOversizedFrameEvent(t, serverPubkey, clientSecret, "scope", 1,
		oversizedStartFrame(payload, 1, oversizedDigest(payload)), false)
	if _, err := cvm.HandleEvent(context.Background(), start); err != nil {
		t.Fatal(err)
	}

	otherSecret := nostr.GeneratePrivateKey()
	unauthorizedChunk := makeOversizedFrameEvent(t, serverPubkey, otherSecret, "scope", 3,
		oversizedChunkFrame(string(payload)), false)
	if _, err := cvm.HandleEvent(context.Background(), unauthorizedChunk); !errors.Is(err, ErrInvalidOversizedTransfer) {
		t.Fatalf("cross-caller transfer frame was accepted: %v", err)
	}
	if cvm.ActiveTransfers() != 1 {
		t.Fatal("a different caller changed the active transfer")
	}

	gap := makeOversizedFrameEvent(t, serverPubkey, clientSecret, "scope", 5,
		oversizedChunkFrame(string(payload)), false)
	if _, err := cvm.HandleEvent(context.Background(), gap); !errors.Is(err, ErrInvalidOversizedTransfer) {
		t.Fatalf("out-of-order gap was accepted: %v", err)
	}
	if cvm.ActiveTransfers() != 0 {
		t.Fatal("malformed transfer did not release its reservation")
	}
	if cvm.Stats().InboundTransferFailures != 2 {
		t.Fatalf("unexpected failure counters: %+v", cvm.Stats())
	}
}

func TestContextVMRejectsCEP22DigestMismatchAndConflictingDuplicates(t *testing.T) {
	cvm, _, serverPubkey, _, clientSecret := newContextVMTestServer(t,
		ContextVMOptions{Capabilities: ContextVMCapabilities{OversizedTransfer: true}}, ServerInfo{})
	payload := []byte(`{"jsonrpc":"2.0","id":9,"method":"ping"}`)
	start := makeOversizedFrameEvent(t, serverPubkey, clientSecret, "bad-digest", 1,
		oversizedStartFrame(payload, 1, oversizedDigest([]byte("different"))), false)
	if _, err := cvm.HandleEvent(context.Background(), start); err != nil {
		t.Fatal(err)
	}
	chunk := makeOversizedFrameEvent(t, serverPubkey, clientSecret, "bad-digest", 3,
		oversizedChunkFrame(string(payload)), false)
	if _, err := cvm.HandleEvent(context.Background(), chunk); err != nil {
		t.Fatal(err)
	}
	end := makeOversizedFrameEvent(t, serverPubkey, clientSecret, "bad-digest", 4, oversizedEndFrame(), false)
	if _, err := cvm.HandleEvent(context.Background(), end); !errors.Is(err, ErrInvalidOversizedTransfer) {
		t.Fatalf("digest mismatch was accepted: %v", err)
	}
	if cvm.ActiveTransfers() != 0 {
		t.Fatal("digest failure leaked transfer state")
	}

	start = makeOversizedFrameEvent(t, serverPubkey, clientSecret, "duplicate", 1,
		oversizedStartFrame(payload, 1, oversizedDigest(payload)), false)
	if _, err := cvm.HandleEvent(context.Background(), start); err != nil {
		t.Fatal(err)
	}
	chunk = makeOversizedFrameEvent(t, serverPubkey, clientSecret, "duplicate", 3,
		oversizedChunkFrame(string(payload)), false)
	if _, err := cvm.HandleEvent(context.Background(), chunk); err != nil {
		t.Fatal(err)
	}
	conflict := makeOversizedFrameEvent(t, serverPubkey, clientSecret, "duplicate", 3,
		oversizedChunkFrame("different"), false)
	if _, err := cvm.HandleEvent(context.Background(), conflict); !errors.Is(err, ErrInvalidOversizedTransfer) {
		t.Fatalf("conflicting duplicate chunk was accepted: %v", err)
	}
	if cvm.ActiveTransfers() != 0 {
		t.Fatal("conflicting duplicate leaked transfer state")
	}
}

func TestContextVMExpiresIncompleteCEP22Transfers(t *testing.T) {
	options := ContextVMOptions{
		Capabilities:      ContextVMCapabilities{OversizedTransfer: true},
		OversizedTransfer: OversizedTransferPolicy{TransferTimeout: 150 * time.Millisecond},
	}
	cvm, publisher, serverPubkey, _, clientSecret := newContextVMTestServer(t, options, ServerInfo{})
	payload := []byte(`{"jsonrpc":"2.0","id":4,"method":"ping"}`)
	start := makeOversizedFrameEvent(t, serverPubkey, clientSecret, "expires", 1,
		oversizedStartFrame(payload, 1, oversizedDigest(payload)), false)
	if _, err := cvm.HandleEvent(context.Background(), start); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for (cvm.ActiveTransfers() != 0 || len(publisher.snapshot()) < 2) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if cvm.ActiveTransfers() != 0 || cvm.Stats().InboundTransferTimeouts != 1 {
		t.Fatalf("incomplete transfer was not expired: active=%d stats=%+v",
			cvm.ActiveTransfers(), cvm.Stats())
	}
	events := publisher.snapshot()
	if len(events) < 2 {
		var frames []contextVMRequest
		for _, event := range events {
			frames = append(frames, openTransferEvent(t, event, clientSecret))
		}
		t.Fatalf("timeout did not publish accept and abort controls: %+v", frames)
	}
	foundAbort := false
	for _, event := range events {
		frame := openTransferEvent(t, event, clientSecret)
		foundAbort = foundAbort || frame.Params.CVM.FrameType == "abort"
	}
	if !foundAbort {
		t.Fatal("transfer timeout did not publish a CEP-22 abort frame")
	}
}

func FuzzOversizedTransferReceiver(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0, 1, 2, 3, 4, 5, 0xff})
	f.Add([]byte{0x11, 0x29, 0x43, 0x5d, 0x77, 0x91, 0xab})

	f.Fuzz(func(t *testing.T, operations []byte) {
		policy := OversizedTransferPolicy{
			MaxTransferBytes: 128, MaxTransferChunks: 8,
			MaxConcurrentTransfers: 4, MaxTransfersPerCaller: 2,
			MaxBufferedBytes: 512, MaxBufferedBytesPerCaller: 256,
			MaxChunkBytes: 32, MaxOutOfOrderWindow: 4,
			MaxOutOfOrderChunks: 4, TransferTimeout: time.Hour,
		}
		receiver := newOversizedTransferReceiver(policy)
		frameTypes := []string{"start", "accept", "chunk", "end", "abort", "unknown"}
		digest := "sha256:" + strings.Repeat("0", 64)
		for index, operation := range operations {
			if index == 256 {
				break
			}
			totalBytes := int(operation%128) + 1
			totalChunks := int(operation%8) + 1
			if totalChunks > totalBytes {
				totalChunks = totalBytes
			}
			frame := contextVMFrame{
				Type: "oversized-transfer", FrameType: frameTypes[int(operation)%len(frameTypes)],
				CompletionMode: "render", Digest: digest, TotalBytes: totalBytes,
				TotalChunks: totalChunks, Data: string([]byte{operation}),
			}
			caller := "caller-" + string(rune('a'+operation%2))
			token := "token-" + string(rune('a'+(operation/2)%4))
			progress := int(operation%16) + 1
			_, _ = receiver.process(
				caller, json.RawMessage(`"token"`), token, progress, frame,
				nostr.Event{Kind: contextvm.RPC}, contextvm.Ephemeral, operation&1 == 1,
			)
			assertOversizedTransferAccounting(t, receiver)
		}
		receiver.clear()
		assertOversizedTransferAccounting(t, receiver)
	})
}

func assertOversizedTransferAccounting(t *testing.T, receiver *oversizedTransferReceiver) {
	t.Helper()
	receiver.mu.Lock()
	defer receiver.mu.Unlock()

	var reservedBytes int
	callerCounts := make(map[string]int)
	callerBytes := make(map[string]int)
	for key, state := range receiver.transfers {
		if state == nil || state.key != key || state.totalBytes < 1 ||
			state.totalBytes > receiver.policy.MaxTransferBytes ||
			state.totalChunks < 1 || state.totalChunks > receiver.policy.MaxTransferChunks {
			t.Fatalf("invalid live transfer state for key %+v: %+v", key, state)
		}
		reservedBytes += state.totalBytes
		callerCounts[key.caller]++
		callerBytes[key.caller] += state.totalBytes
		chunkBytes := 0
		for _, chunk := range state.chunks {
			chunkBytes += len(chunk)
		}
		if chunkBytes != state.chunkBytes || len(state.chunks) > state.totalChunks {
			t.Fatalf("chunk accounting mismatch for %+v: bytes=%d recorded=%d chunks=%d total=%d",
				key, chunkBytes, state.chunkBytes, len(state.chunks), state.totalChunks)
		}
	}
	if reservedBytes != receiver.reservedBytes || reservedBytes > receiver.policy.MaxBufferedBytes {
		t.Fatalf("global reservation mismatch: states=%d tracked=%d limit=%d",
			reservedBytes, receiver.reservedBytes, receiver.policy.MaxBufferedBytes)
	}
	if len(callerCounts) != len(receiver.callerCounts) || len(callerBytes) != len(receiver.callerBytes) {
		t.Fatalf("caller accounting map size mismatch: counts=%v bytes=%v expected=%v/%v",
			receiver.callerCounts, receiver.callerBytes, callerCounts, callerBytes)
	}
	for caller, count := range callerCounts {
		if receiver.callerCounts[caller] != count || count > receiver.policy.MaxTransfersPerCaller ||
			receiver.callerBytes[caller] != callerBytes[caller] ||
			callerBytes[caller] > receiver.policy.MaxBufferedBytesPerCaller {
			t.Fatalf("caller accounting mismatch for %q: count=%d/%d bytes=%d/%d",
				caller, receiver.callerCounts[caller], count,
				receiver.callerBytes[caller], callerBytes[caller])
		}
	}
}
