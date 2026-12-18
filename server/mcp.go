package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/nbd-wtf/go-nostr"
)

const (
	jsonrpcVersion            = "2.0"
	mcpProtocolVersion        = "2025-06-18"
	rpcParseError             = -32700
	rpcInvalidRequest         = -32600
	rpcMethodNotFound         = -32601
	rpcInvalidParams          = -32602
	rpcInternalError          = -32603
	rpcUnauthorized           = -32001
	defaultServerName         = "cordn-server"
	defaultServerTitle        = "ContextVM MLS Coordinator"
	defaultServerVersion      = "0.6.3"
	defaultServerInstructions = "cordn MLS delivery coordinator"
)

var supportedMCPVersions = map[string]struct{}{
	"2024-11-05": {},
	"2025-03-26": {},
	"2025-06-18": {},
}

type ServerInfo struct {
	Name         string
	Title        string
	Version      string
	Instructions string
	Website      string
}

type ToolDefinition struct {
	Name         string         `json:"name"`
	Description  string         `json:"description"`
	InputSchema  map[string]any `json:"inputSchema"`
	OutputSchema map[string]any `json:"outputSchema,omitempty"`
}

type JSONRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type JSONRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *JSONRPCError   `json:"error,omitempty"`
}

type ToolResult struct {
	Content           []any `json:"content"`
	StructuredContent any   `json:"structuredContent"`
}

type CallContext struct {
	Caller           string
	PublicationEvent *nostr.Event
	Sink             MessageSink
}

// RequestAuthorizer lets an embedding host apply its own access policy without
// coupling the Cordn coordinator to organization membership or HTTP routing.
type RequestAuthorizer func(ctx context.Context, caller, method, tool string) error

type AbortableMessageSink interface {
	Abort()
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type MCPServer struct {
	adapter   *Adapter
	info      ServerInfo
	authorize RequestAuthorizer

	mu     sync.Mutex
	active map[string]context.CancelFunc
}

func NewMCPServer(adapter *Adapter, info ServerInfo) *MCPServer {
	return NewMCPServerWithAuthorizer(adapter, info, nil)
}

func NewMCPServerWithAuthorizer(
	adapter *Adapter,
	info ServerInfo,
	authorize RequestAuthorizer,
) *MCPServer {
	if info.Name == "" {
		info.Name = defaultServerName
	}
	if info.Title == "" {
		info.Title = defaultServerTitle
	}
	if info.Version == "" {
		info.Version = defaultServerVersion
	}
	if info.Instructions == "" {
		info.Instructions = defaultServerInstructions
	}
	return &MCPServer{
		adapter:   adapter,
		info:      info,
		authorize: authorize,
		active:    make(map[string]context.CancelFunc),
	}
}

// HandleJSONRPC processes one authenticated MCP request. The caller and
// publication event are supplied by the ContextVM transport, never by JSON.
// Notifications return a nil response and should not be sent to the client.
func (s *MCPServer) HandleJSONRPC(
	ctx context.Context,
	call CallContext,
	payload []byte,
) (*JSONRPCResponse, error) {
	var request jsonRPCRequest
	if err := json.Unmarshal(payload, &request); err != nil {
		return rpcFailure(nil, rpcParseError, "Parse error"), nil
	}
	if request.JSONRPC != jsonrpcVersion || request.Method == "" {
		return rpcFailure(request.ID, rpcInvalidRequest, "Invalid Request"), nil
	}
	if len(request.ID) == 0 {
		return s.handleNotification(call.Caller, request), nil
	}

	id, validID := normalizedRequestID(request.ID)
	if !validID {
		return rpcFailure(nil, rpcInvalidRequest, "Invalid Request"), nil
	}
	callCtx, finish, ok := s.beginRequest(ctx, call.Caller, id)
	if !ok {
		return rpcFailure(request.ID, rpcInvalidRequest, "Request id is already active"), nil
	}
	defer finish()

	if s.authorize != nil {
		if err := s.authorize(callCtx, call.Caller, request.Method, requestedTool(request)); err != nil {
			if callCtx.Err() != nil {
				return nil, nil
			}
			return rpcFailure(request.ID, rpcUnauthorized, "Not authorized"), nil
		}
	}
	result, rpcErr := s.dispatch(callCtx, call, request.Method, request.Params)
	if callCtx.Err() != nil {
		if aborter, ok := call.Sink.(AbortableMessageSink); ok {
			aborter.Abort()
		}
		return nil, nil
	}
	if rpcErr != nil {
		return &JSONRPCResponse{JSONRPC: jsonrpcVersion, ID: request.ID, Error: rpcErr}, nil
	}
	return &JSONRPCResponse{JSONRPC: jsonrpcVersion, ID: request.ID, Result: result}, nil
}

func (s *MCPServer) handleNotification(caller string, request jsonRPCRequest) *JSONRPCResponse {
	switch request.Method {
	case "notifications/initialized":
		return nil
	case "notifications/cancelled":
		var params struct {
			RequestID json.RawMessage `json:"requestId"`
		}
		if json.Unmarshal(request.Params, &params) == nil {
			if id, ok := normalizedRequestID(params.RequestID); ok {
				s.cancelRequest(caller, id)
			}
		}
		// A stale cancellation is intentionally harmless: relays may replay it
		// before the matching request exists in a fresh server process.
		return nil
	default:
		return nil
	}
}

func (s *MCPServer) dispatch(
	ctx context.Context,
	call CallContext,
	method string,
	params json.RawMessage,
) (any, *JSONRPCError) {
	switch method {
	case "initialize":
		return s.initialize(params), nil
	case "ping":
		return struct{}{}, nil
	case "tools/list":
		return s.listTools(params)
	case "tools/call":
		return s.callTool(ctx, call, params)
	default:
		return nil, &JSONRPCError{Code: rpcMethodNotFound, Message: "Method not found"}
	}
}

func (s *MCPServer) initialize(params json.RawMessage) any {
	var input struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(params, &input)
	version := mcpProtocolVersion
	if _, ok := supportedMCPVersions[input.ProtocolVersion]; ok {
		version = input.ProtocolVersion
	}
	serverInfo := map[string]string{
		"name": s.info.Name, "title": s.info.Title, "version": s.info.Version,
	}
	if s.info.Website != "" {
		serverInfo["websiteUrl"] = s.info.Website
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{}},
		"serverInfo":      serverInfo,
		"instructions":    s.info.Instructions,
	}
}

func (s *MCPServer) listTools(params json.RawMessage) (any, *JSONRPCError) {
	var input struct {
		Cursor string `json:"cursor"`
	}
	if len(params) != 0 && string(params) != "null" {
		if err := json.Unmarshal(params, &input); err != nil {
			return nil, invalidParams(err)
		}
	}
	if input.Cursor != "" {
		return nil, &JSONRPCError{Code: rpcInvalidParams, Message: "Unknown tools/list cursor"}
	}
	return map[string]any{"tools": ToolDefinitions()}, nil
}

func (s *MCPServer) callTool(
	ctx context.Context,
	call CallContext,
	params json.RawMessage,
) (any, *JSONRPCError) {
	var input struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &input); err != nil {
		return nil, invalidParams(err)
	}
	if input.Name == "" {
		return nil, &JSONRPCError{Code: rpcInvalidParams, Message: "Missing tool name"}
	}
	if call.Caller == "" {
		return nil, &JSONRPCError{Code: rpcInvalidParams, Message: "Missing injected client pubkey"}
	}
	if input.Arguments == nil {
		input.Arguments = json.RawMessage(`{}`)
	}
	out, err := s.invokeTool(ctx, call, input.Name, input.Arguments)
	if err != nil {
		return nil, toolError(err)
	}
	return ToolResult{Content: []any{}, StructuredContent: out}, nil
}

func (s *MCPServer) invokeTool(
	ctx context.Context,
	call CallContext,
	name string,
	arguments json.RawMessage,
) (any, error) {
	switch name {
	case "kp_publish":
		var input PublishKeyPackageInput
		if err := decodeArguments(arguments, &input); err != nil {
			return nil, err
		}
		return s.adapter.PublishKeyPackage(input, call.Caller, call.PublicationEvent)
	case "kp_list":
		var input ListKeyPackagesInput
		if err := decodeArguments(arguments, &input); err != nil {
			return nil, err
		}
		return s.adapter.ListKeyPackages(input, call.Caller)
	case "kp_take":
		var input ConsumeKeyPackageInput
		if err := decodeArguments(arguments, &input); err != nil {
			return nil, err
		}
		return s.adapter.ConsumeKeyPackage(input, call.Caller)
	case "kp_remove":
		var input RemoveKeyPackagesInput
		if err := decodeArguments(arguments, &input); err != nil {
			return nil, err
		}
		return s.adapter.RemoveKeyPackages(input, call.Caller)
	case "welcome_take":
		var input FetchWelcomesInput
		if err := decodeArguments(arguments, &input); err != nil {
			return nil, err
		}
		return s.adapter.FetchWelcomes(input, call.Caller)
	case "welcome_store":
		var input StoreWelcomeInput
		if err := decodeArguments(arguments, &input); err != nil {
			return nil, err
		}
		return s.adapter.StoreWelcome(input, call.Caller)
	case "join_request_store":
		var input StoreJoinRequestInput
		if err := decodeArguments(arguments, &input); err != nil {
			return nil, err
		}
		return s.adapter.StoreJoinRequest(input, call.Caller)
	case "join_request_take_many":
		var input FetchJoinRequestsInput
		if err := decodeArguments(arguments, &input); err != nil {
			return nil, err
		}
		return s.adapter.FetchJoinRequests(input, call.Caller)
	case "msg_post":
		var input PostMessageInput
		if err := decodeArguments(arguments, &input); err != nil {
			return nil, err
		}
		return s.adapter.PostMessage(input, call.Caller)
	case "msg_fetch_many":
		var input FetchMessagesInput
		if err := decodeArguments(arguments, &input); err != nil {
			return nil, err
		}
		return s.adapter.FetchMessages(input, call.Caller)
	case "msg_sub_many":
		var input SubscribeMessagesInput
		if err := decodeArguments(arguments, &input); err != nil {
			return nil, err
		}
		if call.Sink == nil {
			return nil, errors.New("Expected open stream writer")
		}
		return s.adapter.SubscribeMessages(ctx, input, call.Caller, call.Sink)
	default:
		return nil, fmt.Errorf("Unknown tool %q", name)
	}
}

func decodeArguments[T any](raw json.RawMessage, target *T) error {
	if len(raw) == 0 || string(raw) == "null" {
		raw = json.RawMessage(`{}`)
	}
	if err := json.Unmarshal(raw, target); err != nil {
		return fmt.Errorf("Invalid tool arguments: %w", err)
	}
	return nil
}

func toolError(err error) *JSONRPCError {
	message := err.Error()
	lower := strings.ToLower(message)
	switch {
	case strings.Contains(lower, "credential identity does not match"):
		message = "invalid key package identity"
	case strings.Contains(lower, "unauthorized key package ref"):
		message = "unauthorized key package ref"
	}
	return &JSONRPCError{Code: rpcInvalidParams, Message: message}
}

func invalidParams(err error) *JSONRPCError {
	return &JSONRPCError{Code: rpcInvalidParams, Message: err.Error()}
}

func rpcFailure(id json.RawMessage, code int, message string) *JSONRPCResponse {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return &JSONRPCResponse{
		JSONRPC: jsonrpcVersion,
		ID:      id,
		Error:   &JSONRPCError{Code: code, Message: message},
	}
}

func normalizedRequestID(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", false
	}
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	switch value.(type) {
	case string, float64:
		return string(raw), true
	default:
		return "", false
	}
}

func requestKey(caller, id string) string { return caller + "\x00" + id }

func requestedTool(request jsonRPCRequest) string {
	if request.Method != "tools/call" {
		return ""
	}
	var params struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(request.Params, &params)
	return params.Name
}

func (s *MCPServer) beginRequest(
	parent context.Context,
	caller string,
	id string,
) (context.Context, func(), bool) {
	ctx, cancel := context.WithCancel(parent)
	key := requestKey(caller, id)
	s.mu.Lock()
	if _, exists := s.active[key]; exists {
		s.mu.Unlock()
		cancel()
		return nil, nil, false
	}
	s.active[key] = cancel
	s.mu.Unlock()
	finish := func() {
		s.mu.Lock()
		if s.active[key] != nil {
			delete(s.active, key)
		}
		s.mu.Unlock()
		cancel()
	}
	return ctx, finish, true
}

func (s *MCPServer) cancelRequest(caller, id string) {
	key := requestKey(caller, id)
	s.mu.Lock()
	cancel := s.active[key]
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func ToolDefinitions() []ToolDefinition {
	str := func() map[string]any { return map[string]any{"type": "string", "minLength": 1} }
	integer := func(minimum int) map[string]any {
		return map[string]any{"type": "integer", "minimum": minimum}
	}
	array := func(items map[string]any, minimum, maximum int) map[string]any {
		return map[string]any{
			"type": "array", "items": items, "minItems": minimum, "maxItems": maximum,
		}
	}
	outputArray := func(items map[string]any) map[string]any {
		return map[string]any{"type": "array", "items": items}
	}
	object := func(properties map[string]any, required ...string) map[string]any {
		schema := map[string]any{"type": "object", "properties": properties}
		if len(required) > 0 {
			schema["required"] = required
		}
		return schema
	}
	outputString := map[string]any{"type": "string"}
	outputInteger := map[string]any{"type": "integer"}
	outputBoolean := map[string]any{"type": "boolean"}
	cursor := map[string]any{"type": "string"}
	limit := map[string]any{"type": "integer", "minimum": 1, "maximum": maxPageLimit}
	group := func(cursors ...string) map[string]any {
		properties := map[string]any{"gid": str()}
		for _, name := range cursors {
			properties[name] = integer(1)
		}
		return object(properties, "gid")
	}
	welcomeRef := object(map[string]any{"kp_ref": str(), "at": integer(0)}, "kp_ref", "at")
	joinRef := object(map[string]any{"gid": str(), "pk": str(), "at": integer(0)}, "gid", "pk", "at")
	joinGroupSchema := object(map[string]any{"gid": str(), "cursor": cursor}, "gid")
	base64 := func() map[string]any {
		return map[string]any{"type": "string", "minLength": 1, "contentEncoding": "base64"}
	}
	availablePackage := object(map[string]any{
		"pk": outputString, "kp_ref": outputString, "last_resort": outputBoolean, "at": outputInteger,
	}, "pk", "kp_ref", "last_resort", "at")
	pendingWelcome := object(map[string]any{
		"kp_ref": outputString, "welcome_64": outputString, "at": outputInteger,
		"after": integer(1),
	}, "kp_ref", "welcome_64", "at")
	joinRequest := object(map[string]any{
		"pk": outputString, "kp_ref": outputString, "at": outputInteger, "gid": outputString,
	}, "pk", "kp_ref", "at", "gid")
	groupMessage := object(map[string]any{
		"cursor": outputInteger, "gid": outputString, "msg_64": outputString, "at": outputInteger,
	}, "cursor", "gid", "msg_64", "at")
	event := object(map[string]any{
		"id": outputString, "pubkey": outputString, "created_at": outputInteger,
		"kind": outputInteger, "tags": outputArray(outputArray(outputString)),
		"content": outputString, "sig": outputString,
	}, "id", "pubkey", "created_at", "kind", "tags", "content", "sig")
	consumedPackage := object(map[string]any{
		"pk": outputString, "kp_ref": outputString, "last_resort": outputBoolean,
		"at": outputInteger, "event": event,
	}, "pk", "kp_ref", "last_resort", "at", "event")
	nextPage := object(map[string]any{
		"cursor": cursor, "limit": limit,
	}, "cursor", "limit")
	listPackagesNext := object(map[string]any{
		"search": outputArray(outputString), "cursor": cursor, "limit": limit,
	}, "cursor", "limit")
	joinRequestGroup := object(map[string]any{
		"gid": outputString, "cursor": cursor,
	}, "gid")
	fetchMessagesGroup := object(map[string]any{
		"gid": outputString, "after": integer(1), "before": integer(1),
	}, "gid")

	return []ToolDefinition{
		{Name: "kp_publish", Description: "Publish an MLS key package for the authenticated caller.", InputSchema: object(map[string]any{
			"kp_ref": str(), "kp_64": base64(),
		}, "kp_ref", "kp_64"), OutputSchema: object(map[string]any{
			"kp_ref": outputString, "last_resort": outputBoolean, "at": outputInteger,
		}, "kp_ref", "last_resort", "at")},
		{Name: "kp_list", Description: "List available MLS key packages. Search accepts hex pubkeys or npubs. Omit limit for the legacy complete list; bounded reads return a next continuation.", InputSchema: object(map[string]any{
			"search": array(str(), 0, maxSearchKeysPerRequest), "cursor": cursor, "limit": limit,
		}), OutputSchema: object(map[string]any{
			"keyPackages": outputArray(availablePackage), "next": listPackagesNext,
		}, "keyPackages")},
		{Name: "kp_take", Description: "Consume the next published MLS key package by stable identity or exact reference.", InputSchema: object(map[string]any{
			"id": str(),
		}, "id"), OutputSchema: object(map[string]any{
			"keyPackage": map[string]any{"anyOf": []any{
				consumedPackage, map[string]any{"type": "null"},
			}},
		}, "keyPackage")},
		{Name: "kp_remove", Description: "Remove key packages owned by the authenticated caller.", InputSchema: object(map[string]any{
			"kp_refs": array(str(), 1, maxRemovalRefsPerRequest),
		}, "kp_refs"), OutputSchema: object(map[string]any{
			"kp_refs": outputArray(outputString),
		}, "kp_refs")},
		{Name: "welcome_take", Description: "Fetch pending welcomes for the authenticated caller and acknowledge consumed refs.", InputSchema: object(map[string]any{
			"consumed": array(welcomeRef, 0, maxAcksPerRequest), "cursor": cursor, "limit": limit,
		}), OutputSchema: object(map[string]any{
			"welcomes": outputArray(pendingWelcome), "next": nextPage,
		}, "welcomes")},
		{Name: "welcome_store", Description: "Store an MLS welcome for a target stable identity.", InputSchema: object(map[string]any{
			"target_pk": str(), "kp_ref": str(), "welcome_64": base64(), "after": integer(1),
		}, "target_pk", "kp_ref", "welcome_64"), OutputSchema: object(map[string]any{
			"at": outputInteger,
		}, "at")},
		{Name: "join_request_store", Description: "Store a join request for a group.", InputSchema: object(map[string]any{
			"gid": str(), "kp_ref": str(),
		}, "gid", "kp_ref"), OutputSchema: object(map[string]any{
			"at": outputInteger,
		}, "at")},
		{Name: "join_request_take_many", Description: "Fetch pending join requests for multiple groups and acknowledge consumed refs.", InputSchema: object(map[string]any{
			"groups":   array(joinGroupSchema, 1, maxGroupsPerRequest),
			"consumed": array(joinRef, 0, maxAcksPerRequest),
			"limit":    limit,
		}, "groups"), OutputSchema: object(map[string]any{
			"requests": outputArray(joinRequest), "next": object(map[string]any{
				"groups": outputArray(joinRequestGroup), "limit": limit,
			}, "groups", "limit"),
		}, "requests")},
		{Name: "msg_post", Description: "Post opaque MLS group-message bytes.", InputSchema: object(map[string]any{
			"gid": str(), "msg_64": base64(),
		}, "gid", "msg_64"), OutputSchema: object(map[string]any{
			"cursor": outputInteger, "gid": outputString, "at": outputInteger,
		}, "cursor", "gid", "at")},
		{Name: "msg_fetch_many", Description: "Fetch messages for multiple groups with independent cursors. Bounded reads return a next continuation.", InputSchema: object(map[string]any{
			"groups": array(group("after", "before"), 1, maxGroupsPerRequest), "limit": limit,
		}, "groups"), OutputSchema: object(map[string]any{
			"messages": outputArray(groupMessage), "next": object(map[string]any{
				"groups": outputArray(fetchMessagesGroup), "limit": limit,
			}, "groups"),
		}, "messages")},
		{Name: "msg_sub_many", Description: "Replay and stream opaque MLS messages for multiple groups.", InputSchema: object(map[string]any{
			"groups": array(group("after"), 1, maxGroupsPerRequest),
		}, "groups"), OutputSchema: object(map[string]any{
			"subscribed": map[string]any{"type": "boolean", "enum": []bool{true}},
			"groups":     outputArray(outputString),
		}, "subscribed", "groups")},
	}
}
