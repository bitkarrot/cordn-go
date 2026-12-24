package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	cordn "github.com/bitkarrot/cordn-go"
	"github.com/nbd-wtf/go-nostr"
)

func TestInitializeNegotiatesSupportedVersionAndCapabilities(t *testing.T) {
	adapter, _ := testAdapter(t, disabledAbuse())
	server := NewMCPServer(adapter, ServerInfo{
		Name: "test-cordn", Version: "0.6.3", Website: "https://cordn.example",
	})
	for _, version := range []string{"2024-11-05", "2025-03-26", "2025-06-18"} {
		response, err := server.HandleJSONRPC(context.Background(), CallContext{Caller: "alice"},
			[]byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":%q}}`, version)))
		if err != nil || response == nil || response.Error != nil {
			t.Fatalf("initialize %s: %+v %v", version, response, err)
		}
		result := response.Result.(map[string]any)
		if result["protocolVersion"] != version {
			t.Fatalf("negotiated version: got %v want %s", result["protocolVersion"], version)
		}
		capabilities := result["capabilities"].(map[string]any)
		if _, ok := capabilities["tools"]; !ok {
			t.Fatalf("tools capability missing: %+v", capabilities)
		}
		info := result["serverInfo"].(map[string]string)
		if info["name"] != "test-cordn" || info["version"] != "0.6.3" ||
			info["websiteUrl"] != "https://cordn.example" {
			t.Fatalf("server info: %+v", info)
		}
	}
}

func TestToolsListPublishesAllCordnMethodsAndSchemas(t *testing.T) {
	adapter, _ := testAdapter(t, disabledAbuse())
	server := NewMCPServer(adapter, ServerInfo{})
	response, err := server.HandleJSONRPC(context.Background(), CallContext{Caller: "alice"},
		[]byte(`{"jsonrpc":"2.0","id":"list-1","method":"tools/list"}`))
	if err != nil || response == nil || response.Error != nil {
		t.Fatalf("tools/list: %+v %v", response, err)
	}
	result := response.Result.(map[string]any)
	tools := result["tools"].([]ToolDefinition)
	want := []string{
		"kp_publish", "kp_list", "kp_take", "kp_remove", "welcome_take",
		"welcome_store", "join_request_store", "join_request_take_many",
		"msg_post", "msg_fetch_many", "msg_sub_many",
	}
	if len(tools) != len(want) {
		t.Fatalf("got %d tools, want %d", len(tools), len(want))
	}
	for i, definition := range tools {
		if definition.Name != want[i] {
			t.Fatalf("tool %d: got %q want %q", i, definition.Name, want[i])
		}
		if definition.InputSchema["type"] != "object" {
			t.Fatalf("%s input schema isn't an object: %+v", definition.Name, definition.InputSchema)
		}
		if definition.OutputSchema["type"] != "object" {
			t.Fatalf("%s output schema isn't an object: %+v", definition.Name, definition.OutputSchema)
		}
	}
	publishSchema := tools[0].InputSchema
	required := publishSchema["required"].([]string)
	if len(required) != 2 || required[0] != "kp_ref" || required[1] != "kp_64" {
		t.Fatalf("kp_publish required fields: %#v", required)
	}
	listSchema := tools[1].InputSchema
	if _, ok := listSchema["required"]; ok {
		t.Fatalf("legacy kp_list must allow empty arguments: %+v", listSchema)
	}
	keyPackageOutput := tools[2].OutputSchema["properties"].(map[string]any)["keyPackage"].(map[string]any)
	if len(keyPackageOutput["anyOf"].([]any)) != 2 {
		t.Fatalf("kp_take output must describe consumed package or null: %+v", keyPackageOutput)
	}
}

func TestToolsCallUsesInjectedCallerAndEventAndReturnsStructuredContent(t *testing.T) {
	adapter, _ := testAdapter(t, disabledAbuse())
	server := NewMCPServer(adapter, ServerInfo{})
	secret := nostr.GeneratePrivateKey()
	pubkey, err := nostr.GetPublicKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := fixtureBytes(t, "regular_alice", pubkey)
	event := signedPublication(t, secret, pubkey)
	arguments, _ := json.Marshal(map[string]string{
		"kp_ref": "mcp-kp", "kp_64": base64.StdEncoding.EncodeToString(raw),
	})
	payload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 7, "method": "tools/call",
		"params": map[string]any{"name": "kp_publish", "arguments": json.RawMessage(arguments)},
	})
	response, err := server.HandleJSONRPC(context.Background(), CallContext{
		Caller: pubkey, PublicationEvent: event,
	}, payload)
	if err != nil || response == nil || response.Error != nil {
		t.Fatalf("tools/call: %+v %v", response, err)
	}
	result, ok := response.Result.(ToolResult)
	if !ok || len(result.Content) != 0 {
		t.Fatalf("unexpected tool result: %#v", response.Result)
	}
	encoded, err := json.Marshal(result.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var published PublishKeyPackageOutput
	if err := json.Unmarshal(encoded, &published); err != nil || published.Ref != "mcp-kp" || published.LastResort {
		t.Fatalf("structured publication result: %+v %v", published, err)
	}
}

func TestRequestAuthorizerUsesAuthenticatedCallerAndTool(t *testing.T) {
	adapter, _ := testAdapter(t, disabledAbuse())
	var seenCaller, seenMethod, seenTool string
	server := NewMCPServerWithAuthorizer(adapter, ServerInfo{},
		func(_ context.Context, caller, method, tool string) error {
			seenCaller, seenMethod, seenTool = caller, method, tool
			if caller == "blocked" {
				return fmt.Errorf("private policy rejected %s", caller)
			}
			return nil
		},
	)
	request := func(id, caller string) *JSONRPCResponse {
		payload := []byte(fmt.Sprintf(
			`{"jsonrpc":"2.0","id":%q,"method":"tools/call","params":{"name":"msg_post","arguments":{"gid":"g","msg_64":"aGVsbG8="}}}`,
			id,
		))
		response, err := server.HandleJSONRPC(context.Background(), CallContext{Caller: caller}, payload)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}

	denied := request("denied", "blocked")
	if denied.Error == nil || denied.Error.Code != rpcUnauthorized || denied.Error.Message != "Not authorized" {
		t.Fatalf("authorization denial was not sanitized: %+v", denied)
	}
	if seenCaller != "blocked" || seenMethod != "tools/call" || seenTool != "msg_post" {
		t.Fatalf("authorizer context: caller=%q method=%q tool=%q", seenCaller, seenMethod, seenTool)
	}
	messages, err := adapter.coordinator.FetchGroupMessages(cordn.FetchGroupMessagesInput{GroupID: "g"})
	if err != nil || len(messages) != 0 {
		t.Fatalf("denied call reached the adapter: %+v %v", messages, err)
	}

	allowed := request("allowed", "alice")
	if allowed.Error != nil {
		t.Fatalf("allowed request denied: %+v", allowed.Error)
	}
	if seenCaller != "alice" || seenTool != "msg_post" {
		t.Fatalf("allowed request authorizer context: caller=%q tool=%q", seenCaller, seenTool)
	}
}

func TestCancellationIsScopedToCallerAndSuppressesLateResponse(t *testing.T) {
	adapter, _ := testAdapter(t, disabledAbuse())
	server := NewMCPServer(adapter, ServerInfo{})
	sink := &mcpTestSink{started: make(chan struct{})}
	request := []byte(`{"jsonrpc":"2.0","id":"stream-1","method":"tools/call","params":{"name":"msg_sub_many","arguments":{"groups":[{"gid":"group"}]}}}`)
	result := make(chan *JSONRPCResponse, 1)
	go func() {
		response, _ := server.HandleJSONRPC(context.Background(), CallContext{
			Caller: "alice", Sink: sink,
		}, request)
		result <- response
	}()
	select {
	case <-sink.started:
	case <-time.After(time.Second):
		t.Fatal("stream wasn't started")
	}

	cancel := []byte(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"stream-1"}}`)
	_, _ = server.HandleJSONRPC(context.Background(), CallContext{Caller: "bob"}, cancel)
	select {
	case <-result:
		t.Fatal("another caller cancelled the active stream")
	case <-time.After(60 * time.Millisecond):
	}
	_, _ = server.HandleJSONRPC(context.Background(), CallContext{Caller: "alice"}, cancel)
	select {
	case response := <-result:
		if response != nil {
			t.Fatalf("cancelled request emitted a response: %+v", response)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled stream did not stop")
	}
	if sink.active.Load() {
		t.Fatal("cancellation left the stream sink active")
	}
}

func TestStaleCancellationAndUnknownMethodsAreSafe(t *testing.T) {
	adapter, _ := testAdapter(t, disabledAbuse())
	server := NewMCPServer(adapter, ServerInfo{})
	response, err := server.HandleJSONRPC(context.Background(), CallContext{Caller: "alice"},
		[]byte(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`))
	if err != nil || response != nil {
		t.Fatalf("stale cancellation: %+v %v", response, err)
	}
	response, err = server.HandleJSONRPC(context.Background(), CallContext{Caller: "alice"},
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"missing/method"}`))
	if err != nil || response == nil || response.Error == nil || response.Error.Code != rpcMethodNotFound {
		t.Fatalf("unknown method: %+v %v", response, err)
	}
	response, err = server.HandleJSONRPC(context.Background(), CallContext{Caller: "alice"},
		[]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"not-a-tool"}}`))
	if err != nil || response == nil || response.Error == nil || response.Error.Code != rpcInvalidParams {
		t.Fatalf("unknown tool: %+v %v", response, err)
	}
	response, err = server.HandleJSONRPC(context.Background(), CallContext{Caller: "alice"},
		[]byte(`{"jsonrpc":"2.0","id":[],"method":"ping"}`))
	if err != nil || response == nil || string(response.ID) != "null" || response.Error == nil {
		t.Fatalf("invalid request id: %+v %v", response, err)
	}
}

type mcpTestSink struct {
	active  atomic.Bool
	started chan struct{}
}

func (s *mcpTestSink) Start(context.Context) bool {
	s.active.Store(true)
	close(s.started)
	return true
}

func (s *mcpTestSink) Write(context.Context, string) bool { return s.active.Load() }
func (s *mcpTestSink) IsActive() bool                     { return s.active.Load() }
func (s *mcpTestSink) Close(context.Context)              { s.active.Store(false) }
func (s *mcpTestSink) Abort()                             { s.active.Store(false) }
