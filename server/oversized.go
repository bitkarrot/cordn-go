package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

var (
	ErrInvalidOversizedTransfer = errors.New("invalid CEP-22 oversized transfer")
	ErrOversizedTransferLimit   = errors.New("CEP-22 oversized transfer limit exceeded")
	ErrOversizedTransferTimeout = errors.New("CEP-22 oversized transfer timed out")
	ErrOversizedTransferAborted = errors.New("CEP-22 oversized transfer aborted")
)

const (
	defaultInboundTransferBytes          = 4 << 20
	defaultInboundTransferChunks         = 1024
	defaultInboundTransfers              = 64
	defaultInboundTransfersPerCaller     = 8
	defaultInboundBufferedBytes          = 16 << 20
	defaultInboundBufferedBytesPerCaller = 8 << 20
	defaultInboundChunkBytes             = 64 << 10
	defaultInboundReorderWindow          = 21
	defaultInboundReorderChunks          = 42
	defaultInboundTransferTimeout        = 5 * time.Minute
)

type OversizedTransferPolicy struct {
	MaxTransferBytes          int
	MaxTransferChunks         int
	MaxConcurrentTransfers    int
	MaxTransfersPerCaller     int
	MaxBufferedBytes          int
	MaxBufferedBytesPerCaller int
	MaxChunkBytes             int
	MaxOutOfOrderWindow       int
	MaxOutOfOrderChunks       int
	TransferTimeout           time.Duration
}

type oversizedTransferKey struct {
	caller string
	token  string
}

type oversizedTransferState struct {
	key             oversizedTransferKey
	rawToken        json.RawMessage
	request         nostr.Event
	wrapKind        int
	totalBytes      int
	totalChunks     int
	digest          string
	startProgress   int
	highestProgress int
	acceptRequired  bool
	accepted        bool
	chunks          map[int]string
	chunkBytes      int
	timer           *time.Timer
}

type oversizedTransferResult struct {
	Payload     []byte
	Complete    bool
	NeedsAccept bool
	Aborted     bool
}

type oversizedTransferReceiver struct {
	mu            sync.Mutex
	policy        OversizedTransferPolicy
	transfers     map[oversizedTransferKey]*oversizedTransferState
	callerCounts  map[string]int
	callerBytes   map[string]int
	reservedBytes int
	onTimeout     func(*oversizedTransferState)
}

func normalizeOversizedTransferPolicy(policy OversizedTransferPolicy) OversizedTransferPolicy {
	if policy.MaxTransferBytes == 0 {
		policy.MaxTransferBytes = defaultInboundTransferBytes
	}
	if policy.MaxTransferChunks == 0 {
		policy.MaxTransferChunks = defaultInboundTransferChunks
	}
	if policy.MaxConcurrentTransfers == 0 {
		policy.MaxConcurrentTransfers = defaultInboundTransfers
	}
	if policy.MaxTransfersPerCaller == 0 {
		policy.MaxTransfersPerCaller = defaultInboundTransfersPerCaller
	}
	if policy.MaxBufferedBytes == 0 {
		policy.MaxBufferedBytes = defaultInboundBufferedBytes
	}
	if policy.MaxBufferedBytesPerCaller == 0 {
		policy.MaxBufferedBytesPerCaller = defaultInboundBufferedBytesPerCaller
	}
	if policy.MaxChunkBytes == 0 {
		policy.MaxChunkBytes = defaultInboundChunkBytes
	}
	if policy.MaxOutOfOrderWindow == 0 {
		policy.MaxOutOfOrderWindow = defaultInboundReorderWindow
	}
	if policy.MaxOutOfOrderChunks == 0 {
		policy.MaxOutOfOrderChunks = defaultInboundReorderChunks
	}
	if policy.TransferTimeout == 0 {
		policy.TransferTimeout = defaultInboundTransferTimeout
	}
	return policy
}

func validateOversizedTransferPolicy(policy OversizedTransferPolicy) error {
	if policy.MaxTransferBytes < 1 || policy.MaxTransferChunks < 1 ||
		policy.MaxConcurrentTransfers < 1 || policy.MaxTransfersPerCaller < 1 ||
		policy.MaxBufferedBytes < policy.MaxTransferBytes ||
		policy.MaxBufferedBytesPerCaller < policy.MaxTransferBytes ||
		policy.MaxChunkBytes < 1 || policy.MaxOutOfOrderWindow < 0 ||
		policy.MaxOutOfOrderChunks < 0 || policy.TransferTimeout <= 0 {
		return errors.New("invalid CEP-22 transfer limits")
	}
	return nil
}

func newOversizedTransferReceiver(policy OversizedTransferPolicy) *oversizedTransferReceiver {
	return &oversizedTransferReceiver{
		policy: policy, transfers: make(map[oversizedTransferKey]*oversizedTransferState),
		callerCounts: make(map[string]int), callerBytes: make(map[string]int),
	}
}

func (r *oversizedTransferReceiver) process(
	caller string,
	rawToken json.RawMessage,
	token string,
	progress int,
	frame contextVMFrame,
	request nostr.Event,
	wrapKind int,
	acceptRequired bool,
) (oversizedTransferResult, error) {
	if caller == "" || token == "" || progress <= 0 {
		return oversizedTransferResult{}, ErrInvalidOversizedTransfer
	}
	key := oversizedTransferKey{caller: caller, token: token}
	r.mu.Lock()
	defer r.mu.Unlock()
	switch frame.FrameType {
	case "start":
		return r.start(key, rawToken, progress, frame, request, wrapKind, acceptRequired)
	case "accept":
		return oversizedTransferResult{}, r.accept(key, progress)
	case "chunk":
		return oversizedTransferResult{}, r.chunk(key, progress, frame.Data)
	case "end":
		return r.end(key, progress)
	case "abort":
		if state := r.transfers[key]; state != nil {
			r.removeLocked(state)
		}
		return oversizedTransferResult{Aborted: true}, nil
	default:
		return oversizedTransferResult{}, ErrInvalidOversizedTransfer
	}
}

func (r *oversizedTransferReceiver) start(
	key oversizedTransferKey,
	rawToken json.RawMessage,
	progress int,
	frame contextVMFrame,
	request nostr.Event,
	wrapKind int,
	acceptRequired bool,
) (oversizedTransferResult, error) {
	if previous := r.transfers[key]; previous != nil {
		r.removeLocked(previous)
		return oversizedTransferResult{}, ErrInvalidOversizedTransfer
	}
	if frame.CompletionMode != "render" || frame.TotalBytes < 1 ||
		frame.TotalBytes > r.policy.MaxTransferBytes || frame.TotalChunks < 1 ||
		frame.TotalChunks > r.policy.MaxTransferChunks || frame.TotalChunks > frame.TotalBytes ||
		!validTransferDigest(frame.Digest) {
		return oversizedTransferResult{}, ErrInvalidOversizedTransfer
	}
	if len(r.transfers) >= r.policy.MaxConcurrentTransfers ||
		r.callerCounts[key.caller] >= r.policy.MaxTransfersPerCaller ||
		r.reservedBytes+frame.TotalBytes > r.policy.MaxBufferedBytes ||
		r.callerBytes[key.caller]+frame.TotalBytes > r.policy.MaxBufferedBytesPerCaller {
		return oversizedTransferResult{}, ErrOversizedTransferLimit
	}
	state := &oversizedTransferState{
		key: key, rawToken: append(json.RawMessage(nil), rawToken...), request: request,
		wrapKind: wrapKind, totalBytes: frame.TotalBytes, totalChunks: frame.TotalChunks,
		digest: frame.Digest, startProgress: progress, highestProgress: progress,
		acceptRequired: acceptRequired, chunks: make(map[int]string, frame.TotalChunks),
	}
	state.timer = time.AfterFunc(r.policy.TransferTimeout, func() { r.expire(key, state) })
	r.transfers[key] = state
	r.callerCounts[key.caller]++
	r.callerBytes[key.caller] += state.totalBytes
	r.reservedBytes += state.totalBytes
	return oversizedTransferResult{NeedsAccept: acceptRequired}, nil
}

func (r *oversizedTransferReceiver) accept(key oversizedTransferKey, progress int) error {
	state := r.transfers[key]
	if state == nil {
		return ErrInvalidOversizedTransfer
	}
	if state.accepted || progress <= state.startProgress {
		r.removeLocked(state)
		return ErrInvalidOversizedTransfer
	}
	state.accepted = true
	state.acceptRequired = true
	if progress > state.highestProgress {
		state.highestProgress = progress
	}
	return nil
}

func (r *oversizedTransferReceiver) chunk(key oversizedTransferKey, progress int, data string) error {
	state := r.transfers[key]
	if state == nil || len(data) == 0 || len(data) > r.policy.MaxChunkBytes {
		if state != nil {
			r.removeLocked(state)
		}
		return ErrInvalidOversizedTransfer
	}
	minimum := state.startProgress + 1
	if state.acceptRequired {
		minimum = state.startProgress + 2
	}
	maximum := state.startProgress + state.totalChunks + 1
	if progress < minimum || progress > maximum {
		r.removeLocked(state)
		return ErrInvalidOversizedTransfer
	}
	next := minimum
	for state.chunks[next] != "" {
		next++
	}
	if progress-next > r.policy.MaxOutOfOrderWindow {
		r.removeLocked(state)
		return ErrOversizedTransferLimit
	}
	if progress > state.startProgress+2 &&
		state.chunks[state.startProgress+1] == "" &&
		state.chunks[state.startProgress+2] == "" {
		r.removeLocked(state)
		return ErrInvalidOversizedTransfer
	}
	if previous, exists := state.chunks[progress]; exists {
		if previous != data {
			r.removeLocked(state)
			return ErrInvalidOversizedTransfer
		}
		return nil
	}
	if state.chunkBytes+len(data) > state.totalBytes {
		r.removeLocked(state)
		return ErrInvalidOversizedTransfer
	}
	state.chunks[progress] = data
	state.chunkBytes += len(data)
	if progress > state.highestProgress {
		state.highestProgress = progress
	}
	if outOfOrderChunkCount(state, minimum) > r.policy.MaxOutOfOrderChunks {
		r.removeLocked(state)
		return ErrOversizedTransferLimit
	}
	return nil
}

func (r *oversizedTransferReceiver) end(key oversizedTransferKey, progress int) (oversizedTransferResult, error) {
	state := r.transfers[key]
	if state == nil {
		return oversizedTransferResult{}, ErrInvalidOversizedTransfer
	}
	if progress <= state.highestProgress || len(state.chunks) != state.totalChunks {
		r.removeLocked(state)
		return oversizedTransferResult{}, ErrInvalidOversizedTransfer
	}
	first, ok := completeChunkRange(state, state.startProgress+1)
	if !ok && state.acceptRequired {
		first, ok = completeChunkRange(state, state.startProgress+2)
	}
	if !ok {
		r.removeLocked(state)
		return oversizedTransferResult{}, ErrInvalidOversizedTransfer
	}
	var payload []byte
	payload = make([]byte, 0, state.totalBytes)
	for index := 0; index < state.totalChunks; index++ {
		payload = append(payload, state.chunks[first+index]...)
	}
	if len(payload) != state.totalBytes {
		r.removeLocked(state)
		return oversizedTransferResult{}, ErrInvalidOversizedTransfer
	}
	digest := sha256.Sum256(payload)
	if state.digest != "sha256:"+hex.EncodeToString(digest[:]) || !validJSONRPCPayload(payload) {
		r.removeLocked(state)
		return oversizedTransferResult{}, ErrInvalidOversizedTransfer
	}
	r.removeLocked(state)
	return oversizedTransferResult{Payload: payload, Complete: true}, nil
}

func (r *oversizedTransferReceiver) markAccepted(caller, token string) {
	r.mu.Lock()
	if state := r.transfers[oversizedTransferKey{caller: caller, token: token}]; state != nil {
		state.accepted = true
	}
	r.mu.Unlock()
}

func (r *oversizedTransferReceiver) abort(caller, token string) {
	r.mu.Lock()
	if state := r.transfers[oversizedTransferKey{caller: caller, token: token}]; state != nil {
		r.removeLocked(state)
	}
	r.mu.Unlock()
}

func (r *oversizedTransferReceiver) removeLocked(state *oversizedTransferState) {
	if current := r.transfers[state.key]; current != state {
		return
	}
	delete(r.transfers, state.key)
	state.timer.Stop()
	r.callerCounts[state.key.caller]--
	if r.callerCounts[state.key.caller] == 0 {
		delete(r.callerCounts, state.key.caller)
	}
	r.callerBytes[state.key.caller] -= state.totalBytes
	if r.callerBytes[state.key.caller] == 0 {
		delete(r.callerBytes, state.key.caller)
	}
	r.reservedBytes -= state.totalBytes
}

func (r *oversizedTransferReceiver) expire(key oversizedTransferKey, state *oversizedTransferState) {
	r.mu.Lock()
	if r.transfers[key] != state {
		r.mu.Unlock()
		return
	}
	r.removeLocked(state)
	onTimeout := r.onTimeout
	r.mu.Unlock()
	if onTimeout != nil {
		onTimeout(state)
	}
}

func (r *oversizedTransferReceiver) clear() {
	r.mu.Lock()
	for _, state := range r.transfers {
		state.timer.Stop()
	}
	r.transfers = make(map[oversizedTransferKey]*oversizedTransferState)
	r.callerCounts = make(map[string]int)
	r.callerBytes = make(map[string]int)
	r.reservedBytes = 0
	r.mu.Unlock()
}

func (r *oversizedTransferReceiver) activeCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.transfers)
}

func validTransferDigest(digest string) bool {
	if len(digest) != len("sha256:")+64 || digest[:len("sha256:")] != "sha256:" {
		return false
	}
	_, err := hex.DecodeString(digest[len("sha256:"):])
	return err == nil
}

func validJSONRPCPayload(payload []byte) bool {
	if !json.Valid(payload) {
		return false
	}
	var message struct {
		JSONRPC string          `json:"jsonrpc"`
		Method  string          `json:"method"`
		ID      json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(payload, &message); err != nil || message.JSONRPC != jsonrpcVersion {
		return false
	}
	return message.Method != ""
}

func completeChunkRange(state *oversizedTransferState, first int) (int, bool) {
	if state == nil {
		return 0, false
	}
	for index := 0; index < state.totalChunks; index++ {
		if _, exists := state.chunks[first+index]; !exists {
			return 0, false
		}
	}
	return first, true
}

func outOfOrderChunkCount(state *oversizedTransferState, first int) int {
	next := first
	for {
		if _, exists := state.chunks[next]; !exists {
			break
		}
		next++
	}
	return len(state.chunks) - (next - first)
}
