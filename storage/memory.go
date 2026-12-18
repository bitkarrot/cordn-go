package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"sync"

	cordn "github.com/Cordn-msg/cordn-go"
)

var ErrMemorySequenceExhausted = errors.New("in-memory storage sequence exhausted")

// Memory is a process-local implementation of Cordn's storage contract.
// Records are copied on both write and read so callers cannot mutate storage
// through retained byte slices.
type Memory struct {
	mu sync.RWMutex

	keyPackages   map[string][]cordn.KeyPackage
	welcomes      map[string][]cordn.Welcome
	joinRequests  map[string][]cordn.JoinRequest
	groupMessages map[string][]cordn.GroupMessage
	nextSequence  int64
}

// NewMemory creates an independent process-local store.
func NewMemory() *Memory {
	return &Memory{
		keyPackages:   make(map[string][]cordn.KeyPackage),
		welcomes:      make(map[string][]cordn.Welcome),
		joinRequests:  make(map[string][]cordn.JoinRequest),
		groupMessages: make(map[string][]cordn.GroupMessage),
		nextSequence:  1,
	}
}

func (s *Memory) ensureMapsLocked() {
	if s.keyPackages == nil {
		s.keyPackages = make(map[string][]cordn.KeyPackage)
	}
	if s.welcomes == nil {
		s.welcomes = make(map[string][]cordn.Welcome)
	}
	if s.joinRequests == nil {
		s.joinRequests = make(map[string][]cordn.JoinRequest)
	}
	if s.groupMessages == nil {
		s.groupMessages = make(map[string][]cordn.GroupMessage)
	}
}

func (s *Memory) nextSequenceLocked() (int64, error) {
	if s.nextSequence <= 0 {
		s.nextSequence = 1
	}
	if s.nextSequence == math.MaxInt64 {
		return 0, ErrMemorySequenceExhausted
	}
	sequence := s.nextSequence
	s.nextSequence++
	return sequence, nil
}

func cloneBytes(value []byte) []byte {
	if value == nil {
		return nil
	}
	return append([]byte(nil), value...)
}

func cloneKeyPackage(record cordn.KeyPackage) cordn.KeyPackage {
	record.Bytes = cloneBytes(record.Bytes)
	record.PublicationEvent = json.RawMessage(cloneBytes(record.PublicationEvent))
	return record
}

func cloneWelcome(record cordn.Welcome) cordn.Welcome {
	record.Bytes = cloneBytes(record.Bytes)
	if record.JoinAfterCursor != nil {
		cursor := *record.JoinAfterCursor
		record.JoinAfterCursor = &cursor
	}
	return record
}

func cloneJoinRequest(record cordn.JoinRequest) cordn.JoinRequest {
	return record
}

func cloneGroupMessage(record cordn.GroupMessage) cordn.GroupMessage {
	record.Bytes = cloneBytes(record.Bytes)
	return record
}

func (s *Memory) findKeyPackageLocked(ref string) (string, int, cordn.KeyPackage, bool) {
	for identity, records := range s.keyPackages {
		for index, record := range records {
			if record.Ref == ref {
				return identity, index, record, true
			}
		}
	}
	return "", 0, cordn.KeyPackage{}, false
}

func (s *Memory) removeKeyPackageLocked(identity string, index int) cordn.KeyPackage {
	records := s.keyPackages[identity]
	record := records[index]
	copy(records[index:], records[index+1:])
	records[len(records)-1] = cordn.KeyPackage{}
	records = records[:len(records)-1]
	if len(records) == 0 {
		delete(s.keyPackages, identity)
	} else {
		s.keyPackages[identity] = records
	}
	return record
}

func (s *Memory) PublishKeyPackage(record cordn.KeyPackage) (cordn.KeyPackage, error) {
	if !json.Valid(record.PublicationEvent) {
		return record, errors.New("publication event must be JSON")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMapsLocked()
	if _, _, _, exists := s.findKeyPackageLocked(record.Ref); exists {
		return record, fmt.Errorf("duplicate key package reference %q", record.Ref)
	}
	sequence, err := s.nextSequenceLocked()
	if err != nil {
		return record, err
	}
	record.Sequence = sequence
	record = cloneKeyPackage(record)
	s.keyPackages[record.StablePubkey] = append(s.keyPackages[record.StablePubkey], record)
	return cloneKeyPackage(record), nil
}

func (s *Memory) ListKeyPackages(identity string) ([]cordn.KeyPackage, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	records := s.keyPackages[identity]
	out := make([]cordn.KeyPackage, len(records))
	for i, record := range records {
		out[i] = cloneKeyPackage(record)
	}
	return out, nil
}

func (s *Memory) ListAllKeyPackages(identities []string) ([]cordn.KeyPackageMetadata, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	allowed := make(map[string]struct{}, len(identities))
	for _, identity := range identities {
		allowed[identity] = struct{}{}
	}
	out := make([]cordn.KeyPackageMetadata, 0)
	for identity, records := range s.keyPackages {
		if identities != nil {
			if _, ok := allowed[identity]; !ok {
				continue
			}
		}
		for _, record := range records {
			out = append(out, cordn.KeyPackageMetadata{
				Sequence: record.Sequence, StablePubkey: record.StablePubkey,
				Ref: record.Ref, LastResort: record.LastResort,
				PublishedAt: record.PublishedAt,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Sequence < out[j].Sequence })
	return out, nil
}

func (s *Memory) ListKeyPackagesPage(
	after, before int64,
	identities []string,
	limit int,
	descending bool,
) ([]cordn.KeyPackageMetadata, error) {
	if limit < 0 {
		return nil, errors.New("negative page limit")
	}
	records, err := s.ListAllKeyPackages(identities)
	if err != nil {
		return nil, err
	}
	if descending {
		for left, right := 0, len(records)-1; left < right; left, right = left+1, right-1 {
			records[left], records[right] = records[right], records[left]
		}
	}
	out := make([]cordn.KeyPackageMetadata, 0, min(limit, len(records)))
	for _, record := range records {
		if record.Sequence <= after || record.Sequence >= before {
			continue
		}
		if len(out) == limit {
			break
		}
		out = append(out, record)
	}
	return out, nil
}

func (s *Memory) LastKeyPackageSequence() (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var last int64
	for _, records := range s.keyPackages {
		for _, record := range records {
			if record.Sequence > last {
				last = record.Sequence
			}
		}
	}
	return last, nil
}

func (s *Memory) GetKeyPackage(ref string) (*cordn.KeyPackage, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, _, record, found := s.findKeyPackageLocked(ref)
	if !found {
		return nil, nil
	}
	out := cloneKeyPackage(record)
	return &out, nil
}

func (s *Memory) RemoveKeyPackage(ref string) (*cordn.KeyPackage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	identity, index, _, found := s.findKeyPackageLocked(ref)
	if !found {
		return nil, nil
	}
	record := cloneKeyPackage(s.removeKeyPackageLocked(identity, index))
	return &record, nil
}

func (s *Memory) ConsumeKeyPackage(identifier string) (*cordn.KeyPackage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if identity, index, record, found := s.findKeyPackageLocked(identifier); found {
		if !record.LastResort {
			record = s.removeKeyPackageLocked(identity, index)
		}
		out := cloneKeyPackage(record)
		return &out, nil
	}

	records := s.keyPackages[identifier]
	for index, record := range records {
		if !record.LastResort {
			out := cloneKeyPackage(s.removeKeyPackageLocked(identifier, index))
			return &out, nil
		}
	}
	if len(records) == 0 {
		return nil, nil
	}
	out := cloneKeyPackage(records[len(records)-1])
	return &out, nil
}

func (s *Memory) StoreWelcome(record cordn.Welcome) (cordn.Welcome, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMapsLocked()
	sequence, err := s.nextSequenceLocked()
	if err != nil {
		return record, err
	}
	record.Sequence = sequence
	record = cloneWelcome(record)
	s.welcomes[record.TargetPubkey] = append(s.welcomes[record.TargetPubkey], record)
	return cloneWelcome(record), nil
}

func welcomeAcknowledged(record cordn.Welcome, consumed []cordn.WelcomeRef) bool {
	for _, ref := range consumed {
		if ref.KeyPackageRef == record.KeyPackageRef && ref.CreatedAt == record.CreatedAt {
			return true
		}
	}
	return false
}

func (s *Memory) fetchWelcomesLocked(target string, consumed []cordn.WelcomeRef) []cordn.Welcome {
	records := s.welcomes[target]
	out := make([]cordn.Welcome, 0, len(records))
	for _, record := range records {
		if welcomeAcknowledged(record, consumed) {
			continue
		}
		out = append(out, cloneWelcome(record))
	}
	if len(out) == 0 {
		delete(s.welcomes, target)
	} else if len(out) != len(records) {
		s.welcomes[target] = out
	}
	return out
}

func (s *Memory) FetchWelcomes(target string, consumed []cordn.WelcomeRef) ([]cordn.Welcome, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fetchWelcomesLocked(target, consumed), nil
}

func (s *Memory) AckWelcomes(target string, consumed []cordn.WelcomeRef) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fetchWelcomesLocked(target, consumed)
	return nil
}

func (s *Memory) ListWelcomesPage(
	target string,
	after, before int64,
	limit int,
) ([]cordn.Welcome, error) {
	if limit < 0 {
		return nil, errors.New("negative page limit")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	records := s.welcomes[target]
	out := make([]cordn.Welcome, 0, min(limit, len(records)))
	for _, record := range records {
		if record.Sequence <= after || record.Sequence >= before {
			continue
		}
		if len(out) == limit {
			break
		}
		out = append(out, cloneWelcome(record))
	}
	return out, nil
}

func (s *Memory) LastWelcomeSequence(target string) (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var last int64
	for _, record := range s.welcomes[target] {
		if record.Sequence > last {
			last = record.Sequence
		}
	}
	return last, nil
}

func joinRequestAcknowledged(record cordn.JoinRequest, consumed []cordn.JoinRequestRef) bool {
	for _, ref := range consumed {
		if ref.RequesterPubkey == record.RequesterPubkey && ref.CreatedAt == record.CreatedAt {
			return true
		}
	}
	return false
}

func (s *Memory) StoreJoinRequest(record cordn.JoinRequest) (cordn.JoinRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMapsLocked()

	records := s.joinRequests[record.GroupID]
	for i := range records {
		if records[i].RequesterPubkey == record.RequesterPubkey {
			records[i].KeyPackageRef = record.KeyPackageRef
			records[i].CreatedAt = record.CreatedAt
			s.joinRequests[record.GroupID] = records
			return cloneJoinRequest(records[i]), nil
		}
	}
	if len(records) >= MaxPendingJoinRequestsPerGroup {
		return record, ErrTooManyJoinRequests
	}
	sequence, err := s.nextSequenceLocked()
	if err != nil {
		return record, err
	}
	record.Sequence = sequence
	record = cloneJoinRequest(record)
	s.joinRequests[record.GroupID] = append(records, record)
	return cloneJoinRequest(record), nil
}

func (s *Memory) fetchJoinRequestsLocked(group string, consumed []cordn.JoinRequestRef) []cordn.JoinRequest {
	records := s.joinRequests[group]
	out := make([]cordn.JoinRequest, 0, len(records))
	for _, record := range records {
		if joinRequestAcknowledged(record, consumed) {
			continue
		}
		out = append(out, cloneJoinRequest(record))
	}
	if len(out) == 0 {
		delete(s.joinRequests, group)
	} else if len(out) != len(records) {
		s.joinRequests[group] = out
	}
	return out
}

func (s *Memory) FetchJoinRequests(group string, consumed []cordn.JoinRequestRef) ([]cordn.JoinRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fetchJoinRequestsLocked(group, consumed), nil
}

func (s *Memory) FetchManyJoinRequests(
	groups []string,
	consumed []cordn.JoinRequestWithGroupRef,
) ([]cordn.JoinRequest, error) {
	if len(groups) == 0 {
		return []cordn.JoinRequest{}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	requested := make(map[string]struct{}, len(groups))
	for _, group := range groups {
		requested[group] = struct{}{}
	}
	consumedByGroup := make(map[string][]cordn.JoinRequestRef)
	for _, ref := range consumed {
		if _, ok := requested[ref.GroupID]; !ok {
			continue
		}
		consumedByGroup[ref.GroupID] = append(consumedByGroup[ref.GroupID], cordn.JoinRequestRef{
			RequesterPubkey: ref.RequesterPubkey, CreatedAt: ref.CreatedAt,
		})
	}

	out := make([]cordn.JoinRequest, 0)
	for _, group := range groups {
		out = append(out, s.fetchJoinRequestsLocked(group, consumedByGroup[group])...)
	}
	return out, nil
}

func (s *Memory) AckJoinRequests(group string, consumed []cordn.JoinRequestRef) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fetchJoinRequestsLocked(group, consumed)
	return nil
}

func (s *Memory) ListJoinRequestsPage(
	group string,
	after, before int64,
	limit int,
) ([]cordn.JoinRequest, error) {
	if limit < 0 {
		return nil, errors.New("negative page limit")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	records := s.joinRequests[group]
	out := make([]cordn.JoinRequest, 0, min(limit, len(records)))
	for _, record := range records {
		if record.Sequence <= after || record.Sequence >= before {
			continue
		}
		if len(out) == limit {
			break
		}
		out = append(out, cloneJoinRequest(record))
	}
	return out, nil
}

func (s *Memory) LastJoinRequestSequence(group string) (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var last int64
	for _, record := range s.joinRequests[group] {
		if record.Sequence > last {
			last = record.Sequence
		}
	}
	return last, nil
}

func (s *Memory) AppendGroupMessage(group string, bytes []byte, createdAt int64) (cordn.GroupMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMapsLocked()
	records := s.groupMessages[group]
	var cursor int64 = 1
	if len(records) > 0 {
		if records[len(records)-1].Cursor == math.MaxInt64 {
			return cordn.GroupMessage{}, errors.New("Unable to allocate per-group message cursor")
		}
		cursor = records[len(records)-1].Cursor + 1
	}
	record := cordn.GroupMessage{
		Cursor: cursor, GroupID: group, Bytes: cloneBytes(bytes), CreatedAt: createdAt,
	}
	s.groupMessages[group] = append(records, record)
	return cloneGroupMessage(record), nil
}

func (s *Memory) FetchGroupMessages(group string, after int64) ([]cordn.GroupMessage, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	records := s.groupMessages[group]
	out := make([]cordn.GroupMessage, 0)
	for _, record := range records {
		if record.Cursor > after {
			out = append(out, cloneGroupMessage(record))
		}
	}
	return out, nil
}

func (s *Memory) FetchGroupMessagesLimit(group string, after int64, limit int) ([]cordn.GroupMessage, error) {
	if limit < 0 {
		return nil, errors.New("negative message limit")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	records := s.groupMessages[group]
	out := make([]cordn.GroupMessage, 0, min(limit, len(records)))
	for _, record := range records {
		if record.Cursor <= after {
			continue
		}
		if len(out) == limit {
			break
		}
		out = append(out, cloneGroupMessage(record))
	}
	return out, nil
}

func (s *Memory) ListGroupMessagesPage(
	group string,
	after, before int64,
	limit int,
) ([]cordn.GroupMessage, error) {
	if limit < 0 {
		return nil, errors.New("negative page limit")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	records := s.groupMessages[group]
	out := make([]cordn.GroupMessage, 0, min(limit, len(records)))
	for _, record := range records {
		if record.Cursor <= after || record.Cursor >= before {
			continue
		}
		if len(out) == limit {
			break
		}
		out = append(out, cloneGroupMessage(record))
	}
	return out, nil
}

func (s *Memory) LastGroupCursor(group string) (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	records := s.groupMessages[group]
	if len(records) == 0 {
		return 0, nil
	}
	return records[len(records)-1].Cursor, nil
}

// DeleteExpired removes only stale welcomes and join requests. It never
// removes group messages, and a nonpositive threshold disables cleanup.
func (s *Memory) DeleteExpired(threshold int64) (welcomes, joins int64, err error) {
	if threshold <= 0 {
		return 0, 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for target, records := range s.welcomes {
		kept := make([]cordn.Welcome, 0, len(records))
		for _, record := range records {
			if record.CreatedAt < threshold {
				welcomes++
				continue
			}
			kept = append(kept, record)
		}
		if len(kept) == 0 {
			delete(s.welcomes, target)
		} else {
			s.welcomes[target] = kept
		}
	}
	for group, records := range s.joinRequests {
		kept := make([]cordn.JoinRequest, 0, len(records))
		for _, record := range records {
			if record.CreatedAt < threshold {
				joins++
				continue
			}
			kept = append(kept, record)
		}
		if len(kept) == 0 {
			delete(s.joinRequests, group)
		} else {
			s.joinRequests[group] = kept
		}
	}
	return welcomes, joins, nil
}

func (s *Memory) Close() error { return nil }

var _ cordn.Storage = (*Memory)(nil)
