package server

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/bitkarrot/cordn-go/internal/contextvm"
	"github.com/nbd-wtf/go-nostr"
)

var (
	ErrOversizedResponse = errors.New("response exceeds configured ContextVM transfer limit")
	ErrStreamLimit       = errors.New("open-stream capacity exceeded")
	ErrOpenStreamFrame   = errors.New("invalid CEP-41 open-stream frame")
	ErrStreamChunkTooBig = errors.New("open-stream chunk exceeds configured limit")
)

const (
	defaultSeenEventLimit      = 8192
	defaultSeenEventTTL        = time.Hour
	defaultMaxOpenStreams      = 256
	defaultMaxStreamsPerCaller = 16
	defaultMaxResponseBytes    = 4 << 20
	defaultResponseThreshold   = 45_000
	defaultResponseChunkBytes  = 8192
	defaultOpenStreamIdle      = 60 * time.Second
	defaultOpenStreamProbe     = 60 * time.Second
	defaultOpenStreamChunk     = 45_000
)

// EventPublisher is the relay-neutral boundary used by the ContextVM event
// layer. Relay supervisors implement it and own connection state and retries.
type EventPublisher interface {
	Publish(context.Context, nostr.Event) error
}

type ContextVMCapabilities struct {
	// These flags advertise the transport features enabled by this server.
	OpenStream        bool
	OversizedTransfer bool
}

type ContextVMOptions struct {
	Capabilities           ContextVMCapabilities
	MaxSeenEvents          int
	SeenEventTTL           time.Duration
	MaxOpenStreams         int
	MaxStreamsPerCaller    int
	MaxResponseBytes       int
	ResponseFragmentLimit  int
	ResponseFragmentBytes  int
	OversizedTransfer      OversizedTransferPolicy
	OpenStreamIdleTimeout  time.Duration
	OpenStreamProbeTimeout time.Duration
	// OpenStreamChunkBytes bounds transport-level CEP-41 frames; callers may
	// write complete records larger than this and the sink splits them safely.
	OpenStreamChunkBytes int
	// ponytail: "end" exists only for the pinned legacy interop client; new
	// runtimes use the CEP-41 "close" frame.
	StreamCloseFrame string
}

type ContextVMEventResult struct {
	Duplicate bool
	Caller    string
	Method    string
	ToolName  string
	Response  *JSONRPCResponse
}

type ContextVMStats struct {
	DuplicateEvents          uint64
	InboundTransfersFinished uint64
	OutboundTransferStarts   uint64
	OutboundTransferChunks   uint64
	OutboundTransferEnds     uint64
	StreamFrames             uint64
	AbortedStreams           uint64
	InboundTransferStarts    uint64
	InboundTransferChunks    uint64
	InboundTransferAborts    uint64
	InboundTransferFailures  uint64
	InboundTransferTimeouts  uint64
}

type contextVMStats struct {
	duplicateEvents          atomic.Uint64
	inboundTransfersFinished atomic.Uint64
	outboundTransferStarts   atomic.Uint64
	outboundTransferChunks   atomic.Uint64
	outboundTransferEnds     atomic.Uint64
	streamFrames             atomic.Uint64
	abortedStreams           atomic.Uint64
	inboundTransferStarts    atomic.Uint64
	inboundTransferChunks    atomic.Uint64
	inboundTransferAborts    atomic.Uint64
	inboundTransferFailures  atomic.Uint64
	inboundTransferTimeouts  atomic.Uint64
}

type seenEntry struct {
	id      string
	expires time.Time
}

type clientCapabilityEntry struct {
	caller    string
	oversized bool
	expires   time.Time
}

type eventDeduper struct {
	mu      sync.Mutex
	limit   int
	ttl     time.Duration
	entries map[string]*list.Element
	order   *list.List
}

func newEventDeduper(limit int, ttl time.Duration) *eventDeduper {
	return &eventDeduper{
		limit: limit, ttl: ttl, entries: make(map[string]*list.Element), order: list.New(),
	}
}

func (d *eventDeduper) add(id string, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for front := d.order.Front(); front != nil; front = d.order.Front() {
		entry := front.Value.(seenEntry)
		if entry.expires.After(now) {
			break
		}
		d.remove(front)
	}
	if _, exists := d.entries[id]; exists {
		return false
	}
	element := d.order.PushBack(seenEntry{id: id, expires: now.Add(d.ttl)})
	d.entries[id] = element
	for d.order.Len() > d.limit {
		d.remove(d.order.Front())
	}
	return true
}

func (d *eventDeduper) remove(element *list.Element) {
	entry := element.Value.(seenEntry)
	delete(d.entries, entry.id)
	d.order.Remove(element)
}

type contextVMStreamKey struct {
	caller string
	token  string
}

type contextVMStreamState struct {
	sink   *contextVMMessageSink
	cancel context.CancelFunc
}

type ContextVMServer struct {
	mcp       *MCPServer
	secret    string
	publicKey string
	publisher EventPublisher
	options   ContextVMOptions
	seen      *eventDeduper
	transfers *oversizedTransferReceiver

	mu              sync.Mutex
	streams         map[contextVMStreamKey]*contextVMStreamState
	capabilities    map[string]*list.Element
	capabilityOrder *list.List
	closed          bool
	wg              sync.WaitGroup
	errors          chan error
	stats           contextVMStats
}

func NewContextVMServer(
	mcp *MCPServer,
	serverPrivateKey string,
	publisher EventPublisher,
	options ContextVMOptions,
) (*ContextVMServer, error) {
	if mcp == nil {
		return nil, errors.New("MCP server is required")
	}
	if publisher == nil {
		return nil, errors.New("ContextVM event publisher is required")
	}
	publicKey, err := nostr.GetPublicKey(serverPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("invalid ContextVM server private key: %w", err)
	}
	if options.MaxSeenEvents == 0 {
		options.MaxSeenEvents = defaultSeenEventLimit
	}
	if options.SeenEventTTL == 0 {
		options.SeenEventTTL = defaultSeenEventTTL
	}
	if options.MaxOpenStreams == 0 {
		options.MaxOpenStreams = defaultMaxOpenStreams
	}
	if options.MaxStreamsPerCaller == 0 {
		options.MaxStreamsPerCaller = defaultMaxStreamsPerCaller
	}
	if options.MaxResponseBytes == 0 {
		options.MaxResponseBytes = defaultMaxResponseBytes
	}
	if options.ResponseFragmentLimit == 0 {
		options.ResponseFragmentLimit = defaultResponseThreshold
	}
	if options.ResponseFragmentBytes == 0 {
		options.ResponseFragmentBytes = defaultResponseChunkBytes
	}
	options.OversizedTransfer = normalizeOversizedTransferPolicy(options.OversizedTransfer)
	if options.OpenStreamIdleTimeout == 0 {
		options.OpenStreamIdleTimeout = defaultOpenStreamIdle
	}
	if options.OpenStreamProbeTimeout == 0 {
		options.OpenStreamProbeTimeout = defaultOpenStreamProbe
	}
	if options.OpenStreamChunkBytes == 0 {
		options.OpenStreamChunkBytes = defaultOpenStreamChunk
	}
	if options.StreamCloseFrame == "" {
		options.StreamCloseFrame = "close"
	}
	if options.MaxSeenEvents < 1 || options.SeenEventTTL < time.Second ||
		options.MaxOpenStreams < 1 || options.MaxStreamsPerCaller < 1 ||
		options.MaxResponseBytes < 1 || options.ResponseFragmentLimit < 1 ||
		options.ResponseFragmentBytes < 1 || options.ResponseFragmentBytes >= options.ResponseFragmentLimit ||
		options.OpenStreamIdleTimeout <= 0 || options.OpenStreamProbeTimeout <= 0 ||
		options.OpenStreamChunkBytes < 1 {
		return nil, errors.New("invalid ContextVM server resource limits")
	}
	if err := validateOversizedTransferPolicy(options.OversizedTransfer); err != nil {
		return nil, err
	}
	if options.StreamCloseFrame != "close" && options.StreamCloseFrame != "end" {
		return nil, errors.New("stream close frame must be close or end")
	}
	if options.OpenStreamChunkBytes > 64<<10 {
		return nil, errors.New("open-stream chunk limit exceeds the ContextVM envelope budget")
	}
	server := &ContextVMServer{
		mcp: mcp, secret: serverPrivateKey, publicKey: publicKey, publisher: publisher,
		options: options, seen: newEventDeduper(options.MaxSeenEvents, options.SeenEventTTL),
		streams:      make(map[contextVMStreamKey]*contextVMStreamState),
		capabilities: make(map[string]*list.Element), capabilityOrder: list.New(),
		errors:    make(chan error, 64),
		transfers: newOversizedTransferReceiver(options.OversizedTransfer),
	}
	server.transfers.onTimeout = func(state *oversizedTransferState) {
		server.stats.inboundTransferTimeouts.Add(1)
		server.report(ErrOversizedTransferTimeout)
		if err := server.sendTransferControl(context.Background(), state.request, state.wrapKind, state.rawToken, "abort", "transfer timed out"); err != nil {
			server.report(err)
		}
	}
	return server, nil
}

func (s *ContextVMServer) PublicKey() string { return s.publicKey }

func (s *ContextVMServer) Errors() <-chan error { return s.errors }

func (s *ContextVMServer) ActiveStreams() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streams)
}

func (s *ContextVMServer) ActiveTransfers() int {
	return s.transfers.activeCount()
}

func (s *ContextVMServer) Stats() ContextVMStats {
	return ContextVMStats{
		DuplicateEvents:          s.stats.duplicateEvents.Load(),
		InboundTransfersFinished: s.stats.inboundTransfersFinished.Load(),
		OutboundTransferStarts:   s.stats.outboundTransferStarts.Load(),
		OutboundTransferChunks:   s.stats.outboundTransferChunks.Load(),
		OutboundTransferEnds:     s.stats.outboundTransferEnds.Load(),
		StreamFrames:             s.stats.streamFrames.Load(),
		AbortedStreams:           s.stats.abortedStreams.Load(),
		InboundTransferStarts:    s.stats.inboundTransferStarts.Load(),
		InboundTransferChunks:    s.stats.inboundTransferChunks.Load(),
		InboundTransferAborts:    s.stats.inboundTransferAborts.Load(),
		InboundTransferFailures:  s.stats.inboundTransferFailures.Load(),
		InboundTransferTimeouts:  s.stats.inboundTransferTimeouts.Load(),
	}
}

// HandleEvent authenticates a ContextVM gift-wrap and dispatches its signed
// inner JSON-RPC message. Long-lived streams are isolated from the caller's
// relay reader; callers should still process ordinary requests concurrently.
func (s *ContextVMServer) HandleEvent(ctx context.Context, outer nostr.Event) (ContextVMEventResult, error) {
	if s.isClosed() {
		return ContextVMEventResult{}, errors.New("ContextVM server is closed")
	}
	inner, err := contextvm.Open(outer, s.secret)
	if err != nil {
		return ContextVMEventResult{}, err
	}
	s.learnClientCapabilities(inner.PubKey, inner.Tags)
	if !s.seen.add(inner.ID, time.Now()) {
		s.stats.duplicateEvents.Add(1)
		return ContextVMEventResult{Duplicate: true, Caller: inner.PubKey}, nil
	}
	return s.handleVerified(ctx, outer.Kind, inner, []byte(inner.Content), false)
}

type contextVMRequest struct {
	Method string             `json:"method"`
	Params contextVMRPCParams `json:"params"`
}

type contextVMFrame struct {
	Type           string `json:"type"`
	FrameType      string `json:"frameType"`
	CompletionMode string `json:"completionMode"`
	ContentType    string `json:"contentType"`
	Nonce          string `json:"nonce"`
	ChunkIndex     int64  `json:"chunkIndex"`
	LastChunkIndex int64  `json:"lastChunkIndex"`
	Data           string `json:"data"`
	Digest         string `json:"digest"`
	TotalBytes     int    `json:"totalBytes"`
	TotalChunks    int    `json:"totalChunks"`
	Reason         string `json:"reason"`
}

type contextVMRPCParams struct {
	Name string `json:"name"`
	Meta struct {
		ProgressToken json.RawMessage `json:"progressToken"`
	} `json:"_meta"`
	ProgressToken json.RawMessage `json:"progressToken"`
	Progress      int             `json:"progress"`
	CVM           contextVMFrame  `json:"cvm"`
}

func (s *ContextVMServer) handleVerified(
	ctx context.Context,
	wrapKind int,
	inner nostr.Event,
	payload []byte,
	reassembled bool,
) (ContextVMEventResult, error) {
	var request contextVMRequest
	_ = json.Unmarshal(payload, &request)
	result := ContextVMEventResult{
		Caller: inner.PubKey, Method: request.Method, ToolName: request.Params.Name,
	}
	if request.Method == "notifications/progress" {
		if request.Params.CVM.Type == "oversized-transfer" {
			return s.handleOversizedProgress(ctx, wrapKind, inner, request.Params)
		}
		if request.Params.CVM.Type == "open-stream" {
			return result, s.handleStreamControl(ctx, inner.PubKey, request.Params)
		}
		return result, nil
	}

	publicationEvent := &inner
	if reassembled {
		publicationEvent = nil
	}
	call := CallContext{Caller: inner.PubKey, PublicationEvent: publicationEvent}
	if request.Method == "tools/call" && request.Params.Name == "msg_sub_many" && !reassembled {
		if !s.options.Capabilities.OpenStream {
			response := requestError(payload, rpcInvalidParams, "open streams are disabled")
			result.Response = response
			return result, s.sendResponse(ctx, inner, wrapKind, response, request.Params.Meta.ProgressToken)
		}
		rawToken := request.Params.Meta.ProgressToken
		token, validToken := normalizeProgressToken(rawToken)
		if validToken {
			sink, streamCtx, finish, err := s.registerStream(ctx, inner, wrapKind, token, rawToken)
			if err != nil {
				response := requestError(payload, rpcInvalidParams, err.Error())
				result.Response = response
				return result, s.sendResponse(ctx, inner, wrapKind, response, rawToken)
			}
			call.Sink = sink
			go func() {
				defer s.wg.Done()
				defer finish()
				response, err := s.mcp.HandleJSONRPC(streamCtx, call, payload)
				if err != nil {
					s.report(err)
					return
				}
				if err := s.sendResponse(streamCtx, inner, wrapKind, response, rawToken); err != nil {
					s.report(err)
				}
			}()
			return result, nil
		}
	}

	response, err := s.mcp.HandleJSONRPC(ctx, call, payload)
	if err != nil {
		return result, err
	}
	result.Response = response
	return result, s.sendResponse(ctx, inner, wrapKind, response, request.Params.Meta.ProgressToken)
}

func (s *ContextVMServer) handleOversizedProgress(
	ctx context.Context,
	wrapKind int,
	inner nostr.Event,
	params contextVMRPCParams,
) (ContextVMEventResult, error) {
	result := ContextVMEventResult{Caller: inner.PubKey, Method: "notifications/progress"}
	if !s.options.Capabilities.OversizedTransfer {
		return result, ErrOversizedTransferLimit
	}
	rawToken := params.ProgressToken
	if len(rawToken) == 0 {
		rawToken = params.Meta.ProgressToken
	}
	token, ok := normalizeProgressToken(rawToken)
	if !ok {
		return result, ErrInvalidOversizedTransfer
	}
	needsAccept := !s.clientSupportsOversized(inner.PubKey)
	transfer, err := s.transfers.process(
		inner.PubKey, rawToken, token, params.Progress, params.CVM, inner, wrapKind, needsAccept,
	)
	if err != nil {
		s.stats.inboundTransferFailures.Add(1)
		if params.CVM.FrameType == "abort" {
			s.stats.inboundTransferAborts.Add(1)
			return result, nil
		}
		_ = s.sendTransferControl(ctx, inner, wrapKind, rawToken, "abort", "invalid oversized transfer")
		return result, err
	}
	switch params.CVM.FrameType {
	case "start":
		s.stats.inboundTransferStarts.Add(1)
		if transfer.NeedsAccept {
			if err := s.sendTransferControl(ctx, inner, wrapKind, rawToken, "accept", "oversized request accepted"); err != nil {
				s.transfers.abort(inner.PubKey, token)
				s.stats.inboundTransferFailures.Add(1)
				return result, err
			}
			s.transfers.markAccepted(inner.PubKey, token)
		}
	case "chunk":
		s.stats.inboundTransferChunks.Add(1)
	case "abort":
		s.stats.inboundTransferAborts.Add(1)
	}
	if !transfer.Complete {
		return result, nil
	}
	s.stats.inboundTransfersFinished.Add(1)
	return s.handleVerified(ctx, wrapKind, inner, transfer.Payload, true)
}

func (s *ContextVMServer) sendTransferControl(
	ctx context.Context,
	request nostr.Event,
	wrapKind int,
	rawToken json.RawMessage,
	frameType string,
	reason string,
) error {
	progress := 2
	frame := map[string]any{
		"type": "oversized-transfer", "frameType": frameType,
	}
	if frameType == "abort" {
		progress = 1
		if reason != "" {
			frame["reason"] = reason
		}
	}
	body := map[string]any{
		"jsonrpc": jsonrpcVersion,
		"method":  "notifications/progress",
		"params": map[string]any{
			"progressToken": rawToken,
			"progress":      progress,
			"cvm":           frame,
		},
	}
	if reason != "" && frameType == "accept" {
		body["params"].(map[string]any)["message"] = reason
	}
	return s.sendRPC(ctx, request, wrapKind, body)
}

func (s *ContextVMServer) registerStream(
	parent context.Context,
	request nostr.Event,
	wrapKind int,
	token string,
	rawToken json.RawMessage,
) (*contextVMMessageSink, context.Context, func(), error) {
	key := contextVMStreamKey{caller: request.PubKey, token: token}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, nil, nil, errors.New("ContextVM server is closed")
	}
	if _, exists := s.streams[key]; exists {
		s.mu.Unlock()
		return nil, nil, nil, errors.New("stream progress token is already active")
	}
	callerStreams := 0
	for active := range s.streams {
		if active.caller == request.PubKey {
			callerStreams++
		}
	}
	if len(s.streams) >= s.options.MaxOpenStreams || callerStreams >= s.options.MaxStreamsPerCaller {
		s.mu.Unlock()
		return nil, nil, nil, ErrStreamLimit
	}
	streamCtx, cancel := context.WithCancel(parent)
	sink := &contextVMMessageSink{
		server: s, request: request, wrapKind: wrapKind, token: rawToken, tokenID: token,
	}
	sink.idleTimeout = s.options.OpenStreamIdleTimeout
	sink.probeTimeout = s.options.OpenStreamProbeTimeout
	sink.chunkIndex.Store(-1)
	s.wg.Add(1)
	s.streams[key] = &contextVMStreamState{sink: sink, cancel: cancel}
	s.mu.Unlock()
	finish := func() {
		s.mu.Lock()
		delete(s.streams, key)
		s.mu.Unlock()
		sink.Abort()
		cancel()
	}
	return sink, streamCtx, finish, nil
}

func (s *ContextVMServer) handleStreamControl(ctx context.Context, caller string, params contextVMRPCParams) error {
	rawToken := params.ProgressToken
	if len(rawToken) == 0 {
		rawToken = params.Meta.ProgressToken
	}
	token, ok := normalizeProgressToken(rawToken)
	if !ok {
		return nil
	}
	key := contextVMStreamKey{caller: caller, token: token}
	s.mu.Lock()
	state := s.streams[key]
	s.mu.Unlock()
	if state == nil {
		return nil
	}
	if params.Progress <= 0 || !state.sink.acceptIncomingProgress(params.Progress) {
		state.sink.abortWithReason(ctx, "invalid stream progress", true)
		return ErrOpenStreamFrame
	}
	switch params.CVM.FrameType {
	case "abort":
		if state.sink.deactivate() {
			s.stats.abortedStreams.Add(1)
		}
	case "ping":
		if len(params.CVM.Nonce) == 0 || len(params.CVM.Nonce) > 128 {
			state.sink.abortWithReason(ctx, "invalid ping nonce", true)
			return ErrOpenStreamFrame
		}
		return state.sink.Pong(ctx, params.CVM.Nonce)
	case "pong":
		state.sink.ObservePong(params.CVM.Nonce)
	case "close":
		state.sink.deactivate()
	case "accept":
		state.sink.markAccepted()
	default:
		state.sink.abortWithReason(ctx, "unsupported open-stream frame", true)
		return ErrOpenStreamFrame
	}
	return nil
}

func hasNostrTag(tags nostr.Tags, name string) bool {
	for _, tag := range tags {
		if len(tag) == 1 && tag[0] == name {
			return true
		}
	}
	return false
}

func (s *ContextVMServer) learnClientCapabilities(caller string, tags nostr.Tags) {
	supportsOversized := hasNostrTag(tags, "support_oversized_transfer")
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.pruneClientCapabilitiesLocked(now)
	if element := s.capabilities[caller]; element != nil {
		entry := element.Value.(clientCapabilityEntry)
		entry.oversized = entry.oversized || supportsOversized
		entry.expires = now.Add(s.options.SeenEventTTL)
		element.Value = entry
		s.capabilityOrder.MoveToBack(element)
		return
	}
	if !supportsOversized {
		return
	}
	element := s.capabilityOrder.PushBack(clientCapabilityEntry{
		caller: caller, oversized: true, expires: now.Add(s.options.SeenEventTTL),
	})
	s.capabilities[caller] = element
	for s.capabilityOrder.Len() > s.options.MaxSeenEvents {
		s.removeClientCapabilityLocked(s.capabilityOrder.Front())
	}
}

func (s *ContextVMServer) clientSupportsOversized(caller string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneClientCapabilitiesLocked(time.Now())
	element := s.capabilities[caller]
	if element == nil {
		return false
	}
	entry := element.Value.(clientCapabilityEntry)
	s.capabilityOrder.MoveToBack(element)
	return entry.oversized
}

func (s *ContextVMServer) pruneClientCapabilitiesLocked(now time.Time) {
	for element := s.capabilityOrder.Front(); element != nil; element = s.capabilityOrder.Front() {
		entry := element.Value.(clientCapabilityEntry)
		if entry.expires.After(now) {
			break
		}
		s.removeClientCapabilityLocked(element)
	}
}

func (s *ContextVMServer) removeClientCapabilityLocked(element *list.Element) {
	entry := element.Value.(clientCapabilityEntry)
	delete(s.capabilities, entry.caller)
	s.capabilityOrder.Remove(element)
}

func requestError(payload []byte, code int, message string) *JSONRPCResponse {
	var request struct {
		ID json.RawMessage `json:"id"`
	}
	_ = json.Unmarshal(payload, &request)
	return rpcFailure(request.ID, code, message)
}

func normalizeProgressToken(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", false
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return text, text != "" && len(text) <= 256
	}
	var number json.Number
	if err := json.Unmarshal(raw, &number); err == nil {
		if _, err := number.Int64(); err == nil {
			return number.String(), len(number.String()) <= 256
		}
		if _, err := number.Float64(); err == nil {
			return number.String(), len(number.String()) <= 256
		}
	}
	return "", false
}

func (s *ContextVMServer) sendResponse(
	ctx context.Context,
	request nostr.Event,
	wrapKind int,
	response *JSONRPCResponse,
	rawToken json.RawMessage,
) error {
	if response == nil {
		return nil
	}
	payload, err := json.Marshal(response)
	if err != nil {
		return err
	}
	if len(payload) > s.options.MaxResponseBytes {
		return s.sendOversizedFallback(ctx, request, wrapKind, response)
	}
	if len(payload) <= s.options.ResponseFragmentLimit {
		return s.sendRPC(ctx, request, wrapKind, json.RawMessage(payload))
	}
	if !s.options.Capabilities.OversizedTransfer {
		return s.sendOversizedFallback(ctx, request, wrapKind, response)
	}
	if _, ok := normalizeProgressToken(rawToken); !ok {
		return s.sendOversizedFallback(ctx, request, wrapKind, response)
	}
	return s.sendOversized(ctx, request, wrapKind, payload, rawToken)
}

func (s *ContextVMServer) sendOversizedFallback(
	ctx context.Context,
	request nostr.Event,
	wrapKind int,
	response *JSONRPCResponse,
) error {
	fallback := JSONRPCResponse{
		JSONRPC: jsonrpcVersion,
		ID:      response.ID,
		Error: &JSONRPCError{
			Code: rpcInternalError, Message: "Response too large for the negotiated transport",
		},
	}
	payload, err := json.Marshal(fallback)
	if err != nil {
		return err
	}
	if len(payload) > s.options.MaxResponseBytes || len(payload) > s.options.ResponseFragmentLimit {
		return ErrOversizedResponse
	}
	return s.sendRPC(ctx, request, wrapKind, json.RawMessage(payload))
}

func (s *ContextVMServer) sendOversized(
	ctx context.Context,
	request nostr.Event,
	wrapKind int,
	payload []byte,
	rawToken json.RawMessage,
) error {
	chunkSize := s.options.ResponseFragmentBytes
	chunks := make([]string, 0, (len(payload)+chunkSize-1)/chunkSize)
	for start := 0; start < len(payload); {
		end := min(start+chunkSize, len(payload))
		for end < len(payload) && !utf8.RuneStart(payload[end]) {
			end--
		}
		if end == start {
			return errors.New("unable to split transfer at a UTF-8 boundary")
		}
		chunks = append(chunks, string(payload[start:end]))
		start = end
	}
	digest := sha256.Sum256(payload)
	startFrame := map[string]any{
		"type": "oversized-transfer", "frameType": "start", "completionMode": "render",
		"digest":     "sha256:" + hex.EncodeToString(digest[:]),
		"totalBytes": len(payload), "totalChunks": len(chunks),
	}
	if err := s.sendProgress(ctx, request, wrapKind, rawToken, 1, startFrame); err != nil {
		return err
	}
	s.stats.outboundTransferStarts.Add(1)
	for index, chunk := range chunks {
		frame := map[string]any{"type": "oversized-transfer", "frameType": "chunk", "data": chunk}
		if err := s.sendProgress(ctx, request, wrapKind, rawToken, index+2, frame); err != nil {
			return err
		}
		s.stats.outboundTransferChunks.Add(1)
	}
	endFrame := map[string]any{"type": "oversized-transfer", "frameType": "end"}
	if err := s.sendProgress(ctx, request, wrapKind, rawToken, len(chunks)+2, endFrame); err != nil {
		return err
	}
	s.stats.outboundTransferEnds.Add(1)
	return nil
}

func (s *ContextVMServer) sendProgress(
	ctx context.Context,
	request nostr.Event,
	wrapKind int,
	token json.RawMessage,
	progress int,
	cvm map[string]any,
) error {
	return s.sendRPC(ctx, request, wrapKind, map[string]any{
		"jsonrpc": jsonrpcVersion,
		"method":  "notifications/progress",
		"params": map[string]any{
			"progressToken": token, "progress": progress, "cvm": cvm,
		},
	})
}

func (s *ContextVMServer) sendRPC(ctx context.Context, request nostr.Event, wrapKind int, body any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	reply := nostr.Event{
		Kind: contextvm.RPC, CreatedAt: nostr.Now(), Content: string(payload),
		Tags: nostr.Tags{
			{"p", request.PubKey}, {"e", request.ID},
			{"support_encryption"}, {"support_encryption_ephemeral"},
		},
	}
	if s.options.Capabilities.OpenStream {
		reply.Tags = append(reply.Tags, nostr.Tag{"support_open_stream"})
	}
	if s.options.Capabilities.OversizedTransfer {
		reply.Tags = append(reply.Tags, nostr.Tag{"support_oversized_transfer"})
	}
	if err := reply.Sign(s.secret); err != nil {
		return err
	}
	outer, err := contextvm.Wrap(reply, request.PubKey, wrapKind)
	if err != nil {
		return err
	}
	return s.publisher.Publish(ctx, outer)
}

func (s *ContextVMServer) report(err error) {
	if err == nil {
		return
	}
	select {
	case s.errors <- err:
	default:
	}
}

func (s *ContextVMServer) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *ContextVMServer) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	streams := make([]*contextVMStreamState, 0, len(s.streams))
	for _, state := range s.streams {
		streams = append(streams, state)
	}
	s.mu.Unlock()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var aborts sync.WaitGroup
	for _, state := range streams {
		aborts.Add(1)
		go func(state *contextVMStreamState) {
			defer aborts.Done()
			state.sink.abortWithReason(shutdownCtx, "server shutting down", true)
		}(state)
		state.cancel()
	}
	aborts.Wait()
	s.transfers.clear()
	s.wg.Wait()
}

type contextVMMessageSink struct {
	server           *ContextVMServer
	request          nostr.Event
	wrapKind         int
	token            json.RawMessage
	tokenID          string
	progress         atomic.Int64
	chunkIndex       atomic.Int64
	active           atomic.Bool
	sendMu           sync.Mutex
	mu               sync.Mutex
	idleTimer        *time.Timer
	probeTimer       *time.Timer
	idleTimeout      time.Duration
	probeTimeout     time.Duration
	pendingProbe     string
	controlNonce     uint64
	lastPeerProgress int
	accepted         bool
}

func (s *contextVMMessageSink) Start(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	s.sendMu.Lock()
	if s.active.Load() {
		s.sendMu.Unlock()
		return true
	}
	s.active.Store(true)
	err := s.sendFrameLocked(ctx, map[string]any{"frameType": "start"})
	s.sendMu.Unlock()
	if err != nil {
		s.stopAndDeactivate()
		s.server.report(err)
		return false
	}
	s.armIdle()
	return true
}

func (s *contextVMMessageSink) Write(ctx context.Context, data string) bool {
	if ctx.Err() != nil {
		return false
	}
	s.sendMu.Lock()
	if !s.active.Load() {
		s.sendMu.Unlock()
		return false
	}
	for start := 0; start < len(data) || (len(data) == 0 && start == 0); {
		end := len(data)
		if end-start > s.server.options.OpenStreamChunkBytes {
			end = start + s.server.options.OpenStreamChunkBytes
			for end > start && end < len(data) && !utf8.RuneStart(data[end]) {
				end--
			}
			if end == start {
				s.sendMu.Unlock()
				s.abortWithReason(ctx, "stream rune exceeds configured chunk limit", true)
				s.server.report(ErrStreamChunkTooBig)
				return false
			}
		}
		index := s.chunkIndex.Add(1)
		err := s.sendFrameLocked(ctx, map[string]any{
			"frameType": "chunk", "chunkIndex": index, "data": data[start:end],
		})
		if err != nil {
			s.sendMu.Unlock()
			s.abortWithReason(context.Background(), "failed to publish stream chunk", true)
			s.server.report(err)
			return false
		}
		if len(data) == 0 {
			break
		}
		start = end
	}
	s.sendMu.Unlock()
	s.armIdle()
	return true
}

func (s *contextVMMessageSink) IsActive() bool { return s.active.Load() }

func (s *contextVMMessageSink) Close(ctx context.Context) {
	s.sendMu.Lock()
	if !s.deactivate() {
		s.sendMu.Unlock()
		return
	}
	frame := map[string]any{"frameType": s.server.options.StreamCloseFrame}
	if s.server.options.StreamCloseFrame == "close" {
		last := s.chunkIndex.Load()
		if last >= 0 {
			frame["lastChunkIndex"] = last
		}
	}
	err := s.sendFrameLocked(ctx, frame)
	s.sendMu.Unlock()
	if err != nil {
		s.server.report(err)
	}
}

func (s *contextVMMessageSink) Abort() {
	s.abortWithReason(context.Background(), "stream aborted", true)
}

func (s *contextVMMessageSink) abortWithReason(ctx context.Context, reason string, publish bool) {
	s.sendMu.Lock()
	if !s.deactivate() {
		s.sendMu.Unlock()
		return
	}
	if publish {
		sendCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := s.sendFrameLocked(sendCtx, map[string]any{
			"frameType": "abort", "reason": reason,
		})
		cancel()
		if err != nil {
			s.server.report(err)
		}
	}
	s.sendMu.Unlock()
	s.server.stats.abortedStreams.Add(1)
}

func (s *contextVMMessageSink) deactivate() bool {
	if !s.active.Swap(false) {
		return false
	}
	s.stopKeepalive()
	return true
}

func (s *contextVMMessageSink) stopAndDeactivate() {
	s.active.Store(false)
	s.stopKeepalive()
}

func (s *contextVMMessageSink) Pong(ctx context.Context, nonce string) error {
	s.sendMu.Lock()
	if !s.active.Load() {
		s.sendMu.Unlock()
		return nil
	}
	err := s.sendFrameLocked(ctx, map[string]any{"frameType": "pong", "nonce": nonce})
	s.sendMu.Unlock()
	if err == nil {
		s.armIdle()
	} else {
		s.abortWithReason(context.Background(), "failed to publish stream pong", true)
		s.server.report(err)
	}
	return err
}

func (s *contextVMMessageSink) ObservePong(nonce string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active.Load() || s.pendingProbe == "" || nonce != s.pendingProbe {
		return false
	}
	s.pendingProbe = ""
	if s.probeTimer != nil {
		s.probeTimer.Stop()
		s.probeTimer = nil
	}
	s.armIdleLocked()
	return true
}

func (s *contextVMMessageSink) acceptIncomingProgress(progress int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active.Load() || progress <= s.lastPeerProgress {
		return false
	}
	s.lastPeerProgress = progress
	return true
}

func (s *contextVMMessageSink) markAccepted() {
	s.mu.Lock()
	s.accepted = true
	s.mu.Unlock()
}

func (s *contextVMMessageSink) armIdle() {
	s.mu.Lock()
	s.armIdleLocked()
	s.mu.Unlock()
}

func (s *contextVMMessageSink) armIdleLocked() {
	if !s.active.Load() || s.pendingProbe != "" {
		return
	}
	if s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	s.idleTimer = time.AfterFunc(s.idleTimeout, s.handleIdleTimeout)
}

func (s *contextVMMessageSink) stopKeepalive() {
	s.mu.Lock()
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
	if s.probeTimer != nil {
		s.probeTimer.Stop()
		s.probeTimer = nil
	}
	s.pendingProbe = ""
	s.mu.Unlock()
}

func (s *contextVMMessageSink) handleIdleTimeout() {
	s.mu.Lock()
	if !s.active.Load() || s.pendingProbe != "" {
		s.mu.Unlock()
		return
	}
	s.controlNonce++
	nonce := fmt.Sprintf("%s:%d", s.tokenID, s.controlNonce)
	s.pendingProbe = nonce
	s.probeTimer = time.AfterFunc(s.probeTimeout, func() {
		s.handleProbeTimeout(nonce)
	})
	s.mu.Unlock()

	s.sendMu.Lock()
	err := s.sendFrameLocked(context.Background(), map[string]any{
		"frameType": "ping", "nonce": nonce,
	})
	s.sendMu.Unlock()
	if err == nil {
		return
	}
	s.mu.Lock()
	stillPending := s.pendingProbe == nonce
	s.mu.Unlock()
	if stillPending {
		s.abortWithReason(context.Background(), "failed to send keepalive ping", true)
		s.server.report(err)
	}
}

func (s *contextVMMessageSink) handleProbeTimeout(nonce string) {
	s.mu.Lock()
	pending := s.pendingProbe == nonce
	if pending {
		s.pendingProbe = ""
	}
	s.mu.Unlock()
	if pending {
		s.abortWithReason(context.Background(), "probe timeout", true)
	}
}

func (s *contextVMMessageSink) sendFrameLocked(ctx context.Context, frame map[string]any) error {
	progress := s.progress.Add(1)
	if progress <= 0 {
		return ErrOpenStreamFrame
	}
	frame["type"] = "open-stream"
	err := s.server.sendRPC(ctx, s.request, s.wrapKind, map[string]any{
		"jsonrpc": jsonrpcVersion,
		"method":  "notifications/progress",
		"params": map[string]any{
			"progressToken": s.token, "progress": progress, "cvm": frame,
		},
	})
	if err == nil {
		s.server.stats.streamFrames.Add(1)
	}
	return err
}
