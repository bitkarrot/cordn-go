package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Cordn-msg/cordn-go/internal/contextvm"
	"github.com/nbd-wtf/go-nostr"
)

func TestContextVMOpenStreamCloseFrameIsOrderedAndIndexed(t *testing.T) {
	cvm, publisher, _, serverSecret, clientSecret := newContextVMTestServer(
		t, ContextVMOptions{Capabilities: ContextVMCapabilities{OpenStream: true}}, ServerInfo{},
	)
	request := openStreamRequest(t, cvm.PublicKey(), clientSecret, "close-frame")
	inner, err := contextvm.Open(request, serverSecret)
	if err != nil {
		t.Fatal(err)
	}
	sink := &contextVMMessageSink{
		server: cvm, request: inner, wrapKind: contextvm.Ephemeral,
		token: json.RawMessage(`"close-frame"`), tokenID: "close-frame",
		idleTimeout: time.Hour, probeTimeout: time.Hour,
	}
	sink.chunkIndex.Store(-1)
	if !sink.Start(context.Background()) || !sink.Write(context.Background(), `{"gid":"g","cursor":1}`) {
		t.Fatal("failed to start and write open stream")
	}
	sink.Close(context.Background())
	if sink.IsActive() {
		t.Fatal("closed sink remained active")
	}
	events := publisher.snapshot()
	if len(events) != 3 {
		t.Fatalf("expected start, chunk and close frames, got %d", len(events))
	}
	wantTypes := []string{"start", "chunk", "close"}
	for index, outer := range events {
		message := openTransferEvent(t, outer, clientSecret)
		if message.Params.CVM.FrameType != wantTypes[index] || message.Params.Progress != index+1 {
			t.Fatalf("frame %d out of order: %+v", index, message.Params)
		}
		if index == 2 && message.Params.CVM.LastChunkIndex != 0 {
			t.Fatalf("close lastChunkIndex=%d, want 0", message.Params.CVM.LastChunkIndex)
		}
	}
}

func TestContextVMWriterChunksOneOversizedWriteAtTransportBoundary(t *testing.T) {
	const chunkBytes = 4095
	options := ContextVMOptions{
		Capabilities:         ContextVMCapabilities{OpenStream: true},
		OpenStreamChunkBytes: chunkBytes,
	}
	cvm, publisher, _, serverSecret, clientSecret := newContextVMTestServer(t, options, ServerInfo{})
	request := openStreamRequest(t, cvm.PublicKey(), clientSecret, "large-write")
	inner, err := contextvm.Open(request, serverSecret)
	if err != nil {
		t.Fatal(err)
	}
	sink := &contextVMMessageSink{
		server: cvm, request: inner, wrapKind: contextvm.Ephemeral,
		token: json.RawMessage(`"large-write"`), tokenID: "large-write",
		idleTimeout: time.Hour, probeTimeout: time.Hour,
	}
	sink.chunkIndex.Store(-1)

	payload := strings.Repeat("é🧡x", 2000)
	if !sink.Start(context.Background()) || !sink.Write(context.Background(), payload) {
		t.Fatal("failed to publish a complete oversized stream write")
	}
	sink.Close(context.Background())

	events := publisher.snapshot()
	if len(events) < 4 {
		t.Fatalf("expected start, multiple chunk frames and close; got %d", len(events))
	}
	var assembled strings.Builder
	expectedChunkIndex := int64(0)
	for eventIndex, outer := range events {
		message := openTransferEvent(t, outer, clientSecret)
		frame := message.Params.CVM
		if message.Method != "notifications/progress" || frame.Type != "open-stream" {
			t.Fatalf("unexpected stream event %d: %+v", eventIndex, message)
		}
		switch eventIndex {
		case 0:
			if frame.FrameType != "start" {
				t.Fatalf("first frame type=%q, want start", frame.FrameType)
			}
		case len(events) - 1:
			if frame.FrameType != "close" || frame.LastChunkIndex != expectedChunkIndex-1 {
				t.Fatalf("final frame: %+v", frame)
			}
		default:
			if frame.FrameType != "chunk" || frame.ChunkIndex != expectedChunkIndex {
				t.Fatalf("chunk frame %d: %+v", eventIndex, frame)
			}
			if len(frame.Data) > chunkBytes || !utf8.ValidString(frame.Data) {
				t.Fatalf("invalid UTF-8 chunk size %d", len(frame.Data))
			}
			assembled.WriteString(frame.Data)
			expectedChunkIndex++
		}
	}
	if assembled.String() != payload {
		t.Fatal("transport-level chunking changed the single write payload")
	}
}

func openStreamRequest(t *testing.T, serverPubkey, clientSecret, token string) nostr.Event {
	t.Helper()
	return makeEncryptedRequest(t, serverPubkey, clientSecret, contextvm.Ephemeral, map[string]any{
		"jsonrpc": "2.0", "id": "stream-" + token, "method": "tools/call",
		"params": map[string]any{
			"name": "msg_sub_many",
			"arguments": map[string]any{
				"groups": []any{map[string]any{"gid": "stream-" + token}},
			},
			"_meta": map[string]any{"progressToken": token},
		},
	})
}

func openStreamControl(t *testing.T, serverPubkey, clientSecret, token string, progress int, frame map[string]any) nostr.Event {
	t.Helper()
	return makeOversizedFrameEvent(t, serverPubkey, clientSecret, token, progress, frame, false)
}

func waitForOpenStreamFrame(
	t *testing.T,
	publisher *capturedPublisher,
	clientSecret string,
	frameType string,
	start int,
) (contextVMRequest, int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		events := publisher.snapshot()
		for index := start; index < len(events); index++ {
			message := openTransferEvent(t, events[index], clientSecret)
			if message.Method == "notifications/progress" && message.Params.CVM.Type == "open-stream" &&
				message.Params.CVM.FrameType == frameType {
				return message, index
			}
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for open-stream %q frame", frameType)
	return contextVMRequest{}, 0
}

func TestContextVMOpenStreamKeepalivePongResetsProbe(t *testing.T) {
	options := ContextVMOptions{
		Capabilities:           ContextVMCapabilities{OpenStream: true},
		OpenStreamIdleTimeout:  25 * time.Millisecond,
		OpenStreamProbeTimeout: 100 * time.Millisecond,
	}
	cvm, publisher, serverPubkey, _, clientSecret := newContextVMTestServer(t, options, ServerInfo{})
	if _, err := cvm.HandleEvent(context.Background(), openStreamRequest(t, serverPubkey, clientSecret, "keepalive")); err != nil {
		t.Fatal(err)
	}
	start, startIndex := waitForOpenStreamFrame(t, publisher, clientSecret, "start", 0)
	if start.Params.Progress != 1 {
		t.Fatalf("start progress=%d", start.Params.Progress)
	}
	ping1, ping1Index := waitForOpenStreamFrame(t, publisher, clientSecret, "ping", startIndex+1)
	if ping1.Params.Progress <= start.Params.Progress || ping1.Params.CVM.Nonce == "" {
		t.Fatalf("invalid first keepalive probe: %+v", ping1.Params)
	}

	clientPing := openStreamControl(t, serverPubkey, clientSecret, "keepalive", 1,
		map[string]any{"type": "open-stream", "frameType": "ping", "nonce": "client-probe"})
	if _, err := cvm.HandleEvent(context.Background(), clientPing); err != nil {
		t.Fatal(err)
	}
	serverPong, pongIndex := waitForOpenStreamFrame(t, publisher, clientSecret, "pong", ping1Index+1)
	if serverPong.Params.CVM.Nonce != "client-probe" {
		t.Fatalf("server pong nonce=%q", serverPong.Params.CVM.Nonce)
	}
	serverProbePong := openStreamControl(t, serverPubkey, clientSecret, "keepalive", 2,
		map[string]any{"type": "open-stream", "frameType": "pong", "nonce": ping1.Params.CVM.Nonce})
	if _, err := cvm.HandleEvent(context.Background(), serverProbePong); err != nil {
		t.Fatal(err)
	}
	ping2, _ := waitForOpenStreamFrame(t, publisher, clientSecret, "ping", pongIndex+1)
	if serverPong.Params.Progress <= ping1.Params.Progress || ping2.Params.Progress <= serverPong.Params.Progress {
		t.Fatalf("server progress did not increase: ping=%d pong=%d next ping=%d",
			ping1.Params.Progress, serverPong.Params.Progress, ping2.Params.Progress)
	}
	pong2 := openStreamControl(t, serverPubkey, clientSecret, "keepalive", 3,
		map[string]any{"type": "open-stream", "frameType": "pong", "nonce": ping2.Params.CVM.Nonce})
	if _, err := cvm.HandleEvent(context.Background(), pong2); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	if cvm.ActiveStreams() != 1 {
		t.Fatal("a matching pong did not keep the stream alive")
	}

	abort := openStreamControl(t, serverPubkey, clientSecret, "keepalive", 4,
		map[string]any{"type": "open-stream", "frameType": "abort", "reason": "test cleanup"})
	if _, err := cvm.HandleEvent(context.Background(), abort); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for cvm.ActiveStreams() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if cvm.ActiveStreams() != 0 || cvm.Stats().AbortedStreams != 1 {
		t.Fatalf("client abort did not clean the stream: active=%d stats=%+v",
			cvm.ActiveStreams(), cvm.Stats())
	}
}

func TestContextVMOpenStreamProbeTimeoutAbortsAndReleasesStream(t *testing.T) {
	options := ContextVMOptions{
		Capabilities:           ContextVMCapabilities{OpenStream: true},
		OpenStreamIdleTimeout:  15 * time.Millisecond,
		OpenStreamProbeTimeout: 20 * time.Millisecond,
	}
	cvm, publisher, serverPubkey, _, clientSecret := newContextVMTestServer(t, options, ServerInfo{})
	if _, err := cvm.HandleEvent(context.Background(), openStreamRequest(t, serverPubkey, clientSecret, "timeout")); err != nil {
		t.Fatal(err)
	}
	_, startIndex := waitForOpenStreamFrame(t, publisher, clientSecret, "start", 0)
	waitForOpenStreamFrame(t, publisher, clientSecret, "ping", startIndex+1)
	deadline := time.Now().Add(time.Second)
	for cvm.ActiveStreams() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if cvm.ActiveStreams() != 0 || cvm.Stats().AbortedStreams != 1 {
		t.Fatalf("probe timeout did not release the stream: active=%d stats=%+v",
			cvm.ActiveStreams(), cvm.Stats())
	}
	foundAbort := false
	for _, event := range publisher.snapshot() {
		message := openTransferEvent(t, event, clientSecret)
		if message.Method == "notifications/progress" && message.Params.CVM.Type == "open-stream" &&
			message.Params.CVM.FrameType == "abort" {
			foundAbort = true
		}
	}
	if !foundAbort {
		t.Fatal("probe timeout did not publish an open-stream abort")
	}
}

type failingContextVMPublisher struct{}

func (failingContextVMPublisher) Publish(context.Context, nostr.Event) error {
	return errors.New("simulated relay publish failure")
}

func TestContextVMOpenStreamPublishFailureReleasesState(t *testing.T) {
	adapter, _ := testAdapter(t, disabledAbuse())
	serverSecret := nostr.GeneratePrivateKey()
	serverPubkey, err := nostr.GetPublicKey(serverSecret)
	if err != nil {
		t.Fatal(err)
	}
	cvm, err := NewContextVMServer(
		NewMCPServer(adapter, ServerInfo{}), serverSecret, failingContextVMPublisher{},
		ContextVMOptions{Capabilities: ContextVMCapabilities{OpenStream: true}},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cvm.Close)
	clientSecret := nostr.GeneratePrivateKey()
	if _, err := cvm.HandleEvent(context.Background(), openStreamRequest(t, serverPubkey, clientSecret, "publish-failure")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for cvm.ActiveStreams() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if cvm.ActiveStreams() != 0 {
		t.Fatal("publisher failure leaked an open stream")
	}
	select {
	case err := <-cvm.Errors():
		if err == nil {
			t.Fatal("empty stream-publish error")
		}
	case <-time.After(time.Second):
		t.Fatal("publisher failure was not reported")
	}
}
