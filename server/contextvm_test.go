package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	cordn "github.com/bitkarrot/cordn-go"
	"github.com/bitkarrot/cordn-go/internal/contextvm"
	"github.com/nbd-wtf/go-nostr"
)

type capturedPublisher struct {
	mu     sync.Mutex
	events []nostr.Event
}

func (p *capturedPublisher) Publish(_ context.Context, event nostr.Event) error {
	p.mu.Lock()
	p.events = append(p.events, event)
	p.mu.Unlock()
	return nil
}

func (p *capturedPublisher) snapshot() []nostr.Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]nostr.Event(nil), p.events...)
}

func newContextVMTestServer(t *testing.T, options ContextVMOptions, info ServerInfo) (*ContextVMServer, *capturedPublisher, string, string, string) {
	t.Helper()
	adapter, _ := testAdapter(t, disabledAbuse())
	serverSecret := nostr.GeneratePrivateKey()
	serverPubkey, err := nostr.GetPublicKey(serverSecret)
	if err != nil {
		t.Fatal(err)
	}
	clientSecret := nostr.GeneratePrivateKey()
	publisher := &capturedPublisher{}
	cvm, err := NewContextVMServer(NewMCPServer(adapter, info), serverSecret, publisher, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cvm.Close)
	return cvm, publisher, serverPubkey, serverSecret, clientSecret
}

func makeEncryptedRequest(t *testing.T, serverPubkey, clientSecret string, kind int, content any) nostr.Event {
	t.Helper()
	raw, err := json.Marshal(content)
	if err != nil {
		t.Fatal(err)
	}
	clientPubkey, err := nostr.GetPublicKey(clientSecret)
	if err != nil {
		t.Fatal(err)
	}
	inner := nostr.Event{
		PubKey: clientPubkey, CreatedAt: nostr.Now(), Kind: contextvm.RPC,
		Tags: nostr.Tags{{"p", serverPubkey}}, Content: string(raw),
	}
	if err := inner.Sign(clientSecret); err != nil {
		t.Fatal(err)
	}
	outer, err := contextvm.Wrap(inner, serverPubkey, kind)
	if err != nil {
		t.Fatal(err)
	}
	return outer
}

func TestContextVMServerRejectsPlaintextAndMalformedEnvelopes(t *testing.T) {
	cvm, publisher, serverPubkey, serverSecret, clientSecret := newContextVMTestServer(t, ContextVMOptions{}, ServerInfo{})
	outer := makeEncryptedRequest(t, serverPubkey, clientSecret, contextvm.Ephemeral,
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
	inner, err := contextvm.Open(outer, serverSecret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cvm.HandleEvent(context.Background(), inner); !errors.Is(err, contextvm.ErrInvalidEnvelope) {
		t.Fatalf("plaintext event was not rejected: %v", err)
	}
	outer.Content = "not ciphertext"
	if _, err := cvm.HandleEvent(context.Background(), outer); !errors.Is(err, contextvm.ErrInvalidEnvelope) {
		t.Fatalf("malformed encrypted event was not rejected: %v", err)
	}
	if got := len(publisher.snapshot()); got != 0 {
		t.Fatalf("invalid envelopes produced %d replies", got)
	}
}

func TestContextVMServerCorrelatesAndMirrorsEncryptedReplies(t *testing.T) {
	for _, kind := range []int{contextvm.Ephemeral, contextvm.Stored} {
		t.Run(fmt.Sprint(kind), func(t *testing.T) {
			cvm, publisher, serverPubkey, serverSecret, clientSecret := newContextVMTestServer(t, ContextVMOptions{}, ServerInfo{})
			request := makeEncryptedRequest(t, serverPubkey, clientSecret, kind,
				map[string]any{"jsonrpc": "2.0", "id": "ping-7", "method": "ping"})
			result, err := cvm.HandleEvent(context.Background(), request)
			if err != nil || result.Response == nil || result.Response.Error != nil {
				t.Fatalf("handle ping: %+v %v", result, err)
			}
			events := publisher.snapshot()
			if len(events) != 1 || events[0].Kind != kind {
				t.Fatalf("reply kind/number: %+v", events)
			}
			response, err := contextvm.Open(events[0], clientSecret)
			if err != nil {
				t.Fatal(err)
			}
			requestInner, err := contextvm.Open(request, serverSecret)
			if err != nil {
				t.Fatal(err)
			}
			if response.Kind != contextvm.RPC || response.Tags.FindWithValue("p", result.Caller) == nil ||
				response.Tags.FindWithValue("e", requestInner.ID) == nil {
				t.Fatalf("response correlation tags: %+v", response)
			}
			var body struct {
				JSONRPC string          `json:"jsonrpc"`
				ID      json.RawMessage `json:"id"`
				Result  map[string]any  `json:"result"`
			}
			if err := json.Unmarshal([]byte(response.Content), &body); err != nil {
				t.Fatal(err)
			}
			if body.JSONRPC != "2.0" || string(body.ID) != `"ping-7"` || len(body.Result) != 0 {
				t.Fatalf("unexpected response body: %+v", body)
			}
			for _, tag := range []string{"support_encryption", "support_encryption_ephemeral"} {
				if !hasContextVMTag(response.Tags, tag) {
					t.Fatalf("missing capability tag %q", tag)
				}
			}
			if hasContextVMTag(response.Tags, "support_open_stream") ||
				hasContextVMTag(response.Tags, "support_oversized_transfer") {
				t.Fatalf("unconfigured transport capabilities were advertised: %v", response.Tags)
			}
		})
	}
}

func TestContextVMAuthorizationUsesVerifiedInnerSigner(t *testing.T) {
	adapter, _ := testAdapter(t, disabledAbuse())
	serverSecret := nostr.GeneratePrivateKey()
	serverPubkey, err := nostr.GetPublicKey(serverSecret)
	if err != nil {
		t.Fatal(err)
	}
	clientSecret := nostr.GeneratePrivateKey()
	clientPubkey, err := nostr.GetPublicKey(clientSecret)
	if err != nil {
		t.Fatal(err)
	}
	var authorizedCaller, authorizedMethod, authorizedTool string
	mcp := NewMCPServerWithAuthorizer(adapter, ServerInfo{},
		func(_ context.Context, caller, method, tool string) error {
			authorizedCaller, authorizedMethod, authorizedTool = caller, method, tool
			return errors.New("private policy denial")
		},
	)
	publisher := &capturedPublisher{}
	cvm, err := NewContextVMServer(mcp, serverSecret, publisher, ContextVMOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cvm.Close)

	request := makeEncryptedRequest(t, serverPubkey, clientSecret, contextvm.Ephemeral,
		map[string]any{
			"jsonrpc": "2.0", "id": "denied-1", "method": "tools/call",
			"params": map[string]any{"name": "msg_post", "arguments": map[string]any{
				"gid": "private-group", "msg_64": "aGVsbG8=",
			}},
		})
	result, err := cvm.HandleEvent(context.Background(), request)
	if err != nil || result.Response == nil || result.Response.Error == nil {
		t.Fatalf("denied request did not return an MCP error: %+v %v", result, err)
	}
	if authorizedCaller != clientPubkey || result.Caller != clientPubkey ||
		authorizedMethod != "tools/call" || authorizedTool != "msg_post" {
		t.Fatalf(
			"authorizer identity/context mismatch: caller=%q verified=%q method=%q tool=%q",
			authorizedCaller, result.Caller, authorizedMethod, authorizedTool,
		)
	}
	if result.Response.Error.Code != rpcUnauthorized || result.Response.Error.Message != "Not authorized" {
		t.Fatalf("authorization failure leaked policy details: %+v", result.Response.Error)
	}
	messages, err := adapter.coordinator.FetchGroupMessages(cordn.FetchGroupMessagesInput{GroupID: "private-group"})
	if err != nil || len(messages) != 0 {
		t.Fatalf("unauthorized request reached storage: %+v %v", messages, err)
	}
}

func TestContextVMServerDeduplicatesVerifiedEventIDs(t *testing.T) {
	cvm, publisher, serverPubkey, _, clientSecret := newContextVMTestServer(t, ContextVMOptions{}, ServerInfo{})
	request := makeEncryptedRequest(t, serverPubkey, clientSecret, contextvm.Ephemeral,
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
	first, err := cvm.HandleEvent(context.Background(), request)
	if err != nil || first.Duplicate {
		t.Fatalf("first delivery: %+v %v", first, err)
	}
	second, err := cvm.HandleEvent(context.Background(), request)
	if err != nil || !second.Duplicate {
		t.Fatalf("duplicate delivery: %+v %v", second, err)
	}
	if len(publisher.snapshot()) != 1 || cvm.Stats().DuplicateEvents != 1 {
		t.Fatalf("duplicate produced extra work: events=%d stats=%+v", len(publisher.snapshot()), cvm.Stats())
	}
}

func TestContextVMStreamAbortIsScopedToAuthenticatedCaller(t *testing.T) {
	options := ContextVMOptions{Capabilities: ContextVMCapabilities{OpenStream: true}}
	cvm, publisher, serverPubkey, _, clientSecret := newContextVMTestServer(t, options, ServerInfo{})
	request := makeEncryptedRequest(t, serverPubkey, clientSecret, contextvm.Ephemeral, map[string]any{
		"jsonrpc": "2.0", "id": "stream-1", "method": "tools/call",
		"params": map[string]any{
			"name": "msg_sub_many", "arguments": map[string]any{
				"groups": []any{map[string]any{"gid": "stream-group"}},
			}, "_meta": map[string]any{"progressToken": 41},
		},
	})
	if _, err := cvm.HandleEvent(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	waitFor := func(condition func() bool) {
		t.Helper()
		deadline := time.Now().Add(time.Second)
		for !condition() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if !condition() {
			t.Fatal("timed out waiting for stream state")
		}
	}
	waitFor(func() bool { return len(publisher.snapshot()) >= 1 && cvm.ActiveStreams() == 1 })
	start, err := contextvm.Open(publisher.snapshot()[0], clientSecret)
	if err != nil {
		t.Fatal(err)
	}
	var startFrame contextVMRequest
	if err := json.Unmarshal([]byte(start.Content), &startFrame); err != nil {
		t.Fatal(err)
	}
	if startFrame.Method != "notifications/progress" || startFrame.Params.CVM.FrameType != "start" {
		t.Fatalf("first stream event wasn't start: %s", start.Content)
	}

	abort := func(secret string) {
		t.Helper()
		event := makeEncryptedRequest(t, serverPubkey, secret, contextvm.Ephemeral, map[string]any{
			"jsonrpc": "2.0", "method": "notifications/progress",
			"params": map[string]any{
				"progressToken": "41", "progress": 1,
				"cvm": map[string]any{"type": "open-stream", "frameType": "abort"},
			},
		})
		if _, err := cvm.HandleEvent(context.Background(), event); err != nil {
			t.Fatal(err)
		}
	}
	abort(nostr.GeneratePrivateKey())
	time.Sleep(50 * time.Millisecond)
	if cvm.ActiveStreams() != 1 {
		t.Fatal("a different caller aborted this stream")
	}
	abort(clientSecret)
	waitFor(func() bool { return cvm.ActiveStreams() == 0 })

	var final *nostr.Event
	for _, outer := range publisher.snapshot()[1:] {
		inner, err := contextvm.Open(outer, clientSecret)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(inner.Content, `"id":"stream-1"`) {
			continue
		}
		final = &inner
	}
	if final == nil {
		t.Fatal("stream abort did not produce the final correlated request result")
	}
	if !hasContextVMTag(final.Tags, "support_open_stream") {
		t.Fatal("open-stream support was not advertised when enabled")
	}
	if stats := cvm.Stats(); stats.AbortedStreams != 1 {
		t.Fatalf("stream abort count: %+v", stats)
	}
}

func TestContextVMServerFragmentsUnicodeResponsesWithinBounds(t *testing.T) {
	options := ContextVMOptions{
		Capabilities:          ContextVMCapabilities{OversizedTransfer: true},
		ResponseFragmentLimit: 300,
		ResponseFragmentBytes: 80,
	}
	cvm, publisher, serverPubkey, _, clientSecret := newContextVMTestServer(
		t, options, ServerInfo{Instructions: strings.Repeat("é", 1200)},
	)
	request := makeEncryptedRequest(t, serverPubkey, clientSecret, contextvm.Ephemeral,
		map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "initialize",
			"params": map[string]any{
				"protocolVersion": "2025-06-18", "_meta": map[string]any{"progressToken": 99},
			},
		})
	if _, err := cvm.HandleEvent(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	events := publisher.snapshot()
	if len(events) < 3 {
		t.Fatalf("expected a fragmented response, got %d events", len(events))
	}
	var assembled strings.Builder
	var expectedBytes, expectedDigest, token string
	var expectedChunks int
	for index, outer := range events {
		frameEvent, err := contextvm.Open(outer, clientSecret)
		if err != nil {
			t.Fatal(err)
		}
		var frame struct {
			Method string `json:"method"`
			Params struct {
				ProgressToken json.RawMessage `json:"progressToken"`
				Progress      int             `json:"progress"`
				CVM           struct {
					Type        string `json:"type"`
					FrameType   string `json:"frameType"`
					Data        string `json:"data"`
					Digest      string `json:"digest"`
					TotalBytes  int    `json:"totalBytes"`
					TotalChunks int    `json:"totalChunks"`
				} `json:"cvm"`
			} `json:"params"`
		}
		if err := json.Unmarshal([]byte(frameEvent.Content), &frame); err != nil {
			t.Fatal(err)
		}
		if frame.Method != "notifications/progress" || frame.Params.CVM.Type != "oversized-transfer" {
			t.Fatalf("unexpected transfer frame %d: %s", index, frameEvent.Content)
		}
		if token == "" {
			token = string(frame.Params.ProgressToken)
		} else if token != string(frame.Params.ProgressToken) {
			t.Fatalf("progress token changed: %s", frame.Params.ProgressToken)
		}
		switch frame.Params.CVM.FrameType {
		case "start":
			expectedBytes = fmt.Sprint(frame.Params.CVM.TotalBytes)
			expectedDigest = frame.Params.CVM.Digest
			expectedChunks = frame.Params.CVM.TotalChunks
			if frame.Params.Progress != 1 {
				t.Fatalf("start progress=%d", frame.Params.Progress)
			}
		case "chunk":
			assembled.WriteString(frame.Params.CVM.Data)
		case "end":
			if frame.Params.Progress != expectedChunks+2 {
				t.Fatalf("end progress=%d chunks=%d", frame.Params.Progress, expectedChunks)
			}
		default:
			t.Fatalf("unexpected frame type %q", frame.Params.CVM.FrameType)
		}
	}
	data := []byte(assembled.String())
	digest := sha256.Sum256(data)
	if expectedBytes != fmt.Sprint(len(data)) || expectedDigest != "sha256:"+hex.EncodeToString(digest[:]) {
		t.Fatalf("reassembled response failed bounds/digest: bytes=%d expected=%s digest=%s", len(data), expectedBytes, expectedDigest)
	}
	if !utf8.Valid(data) {
		t.Fatal("transfer chunks did not preserve valid UTF-8")
	}
	var result struct {
		ID     int `json:"id"`
		Result struct {
			Instructions string `json:"instructions"`
		} `json:"result"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if result.ID != 1 || result.Result.Instructions != strings.Repeat("é", 1200) {
		t.Fatal("fragmented initialize response changed while reassembling")
	}
	if stats := cvm.Stats(); stats.OutboundTransferStarts != 1 ||
		stats.OutboundTransferChunks != uint64(expectedChunks) || stats.OutboundTransferEnds != 1 {
		t.Fatalf("transfer counters: %+v", stats)
	}
}

func hasContextVMTag(tags nostr.Tags, name string) bool {
	for _, tag := range tags {
		if len(tag) > 0 && tag[0] == name {
			return true
		}
	}
	return false
}
