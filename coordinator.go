package cordn

import (
	"context"
	"errors"
	"sync"
	"time"
)

const (
	defaultSubscriptionBytes = 32 << 20
	subscriptionQueueSize    = 256
	replayBatchSize          = 32
)

var ErrSubscriptionClosed = errors.New("group message subscription closed")

func cursorOrZero(cursor *int64) int64 {
	if cursor != nil {
		return *cursor
	}
	return 0
}

type Coordinator struct {
	storage Storage
	now     func() int64

	// This lock serializes append/fan-out with stream registration, ensuring a
	// post cannot slip between the high-water snapshot and registration.
	mu          sync.Mutex
	subscribers map[*Subscription]struct{}
	maxBytes    int
	closed      bool
	replayWG    sync.WaitGroup
	closeDone   chan struct{}
	closeErr    error
}

// NewCoordinator takes ownership of storage. now returns Unix milliseconds;
// passing nil uses the local wall clock. There is no transport or global env
// dependency in the coordinator.
func NewCoordinator(storage Storage, now func() int64) *Coordinator {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	return &Coordinator{
		storage: storage, now: now,
		subscribers: make(map[*Subscription]struct{}), maxBytes: defaultSubscriptionBytes,
		closeDone: make(chan struct{}),
	}
}

func (c *Coordinator) Close() error {
	c.mu.Lock()
	if c.closed {
		done := c.closeDone
		c.mu.Unlock()
		<-done
		return c.closeErr
	}
	c.closed = true
	for sub := range c.subscribers {
		c.abortLocked(sub, false)
	}
	c.mu.Unlock()
	c.replayWG.Wait()
	err := c.storage.Close()
	c.mu.Lock()
	c.closeErr = err
	close(c.closeDone)
	c.mu.Unlock()
	return err
}

// PublishKeyPackage stores admission-validated metadata and opaque bytes. MLS
// validation and transport-derived identity binding belong in the adapter.
func (c *Coordinator) PublishKeyPackage(pubkey, ref string, bytes []byte, lastResort bool, event []byte) (KeyPackage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.storage.PublishKeyPackage(KeyPackage{
		StablePubkey: pubkey, Ref: ref, Bytes: bytes, LastResort: lastResort,
		PublishedAt: c.now(), PublicationEvent: event,
	})
}

func (c *Coordinator) ConsumeKeyPackage(id string) (*KeyPackage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.storage.ConsumeKeyPackage(id)
}

func (c *Coordinator) ListKeyPackages(identities []string) ([]KeyPackageMetadata, error) {
	return c.storage.ListAllKeyPackages(identities)
}

func (c *Coordinator) ListKeyPackagesForIdentity(pubkey string) ([]KeyPackage, error) {
	return c.storage.ListKeyPackages(pubkey)
}

func (c *Coordinator) ListKeyPackagesPage(after, before int64, identities []string, limit int, descending bool) ([]KeyPackageMetadata, error) {
	return c.storage.ListKeyPackagesPage(after, before, identities, limit, descending)
}

func (c *Coordinator) LastKeyPackageSequence() (int64, error) {
	return c.storage.LastKeyPackageSequence()
}

func (c *Coordinator) SnapshotKeyPackageSequence() (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.storage.LastKeyPackageSequence()
}

func (c *Coordinator) GetKeyPackage(ref string) (*KeyPackage, error) {
	return c.storage.GetKeyPackage(ref)
}

func (c *Coordinator) RemoveKeyPackage(ref string) (*KeyPackage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.storage.RemoveKeyPackage(ref)
}

func (c *Coordinator) StoreWelcome(target, ref string, bytes []byte, joinAfter *int64) (Welcome, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	pending, err := c.storage.FetchWelcomes(target, nil)
	if err != nil {
		return Welcome{}, err
	}
	at := c.now()
	for _, record := range pending {
		if record.KeyPackageRef != ref {
			continue
		}
		if record.CreatedAt >= at {
			at = record.CreatedAt + 1
		}
		if string(record.Bytes) == string(bytes) && cursorEqual(record.JoinAfterCursor, joinAfter) {
			return record, nil
		}
	}
	return c.storage.StoreWelcome(Welcome{
		TargetPubkey: target, KeyPackageRef: ref, Bytes: bytes,
		JoinAfterCursor: joinAfter, CreatedAt: at,
	})
}

func cursorEqual(a, b *int64) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

func (c *Coordinator) FetchWelcomes(target string, consumed []WelcomeRef) ([]Welcome, error) {
	return c.storage.FetchWelcomes(target, consumed)
}

func (c *Coordinator) AckWelcomes(target string, consumed []WelcomeRef) error {
	return c.storage.AckWelcomes(target, consumed)
}

func (c *Coordinator) ListWelcomesPage(target string, after, before int64, limit int) ([]Welcome, error) {
	return c.storage.ListWelcomesPage(target, after, before, limit)
}

func (c *Coordinator) LastWelcomeSequence(target string) (int64, error) {
	return c.storage.LastWelcomeSequence(target)
}

func (c *Coordinator) SnapshotWelcomeSequence(target string) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.storage.LastWelcomeSequence(target)
}

func (c *Coordinator) StoreJoinRequest(group, requester, ref string) (JoinRequest, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.storage.StoreJoinRequest(JoinRequest{
		GroupID: group, RequesterPubkey: requester, KeyPackageRef: ref, CreatedAt: c.now(),
	})
}

func (c *Coordinator) FetchJoinRequests(group string, consumed []JoinRequestRef) ([]JoinRequest, error) {
	return c.storage.FetchJoinRequests(group, consumed)
}

func (c *Coordinator) FetchManyJoinRequests(groups []string, consumed []JoinRequestWithGroupRef) ([]JoinRequest, error) {
	return c.storage.FetchManyJoinRequests(groups, consumed)
}

func (c *Coordinator) AckJoinRequests(group string, consumed []JoinRequestRef) error {
	return c.storage.AckJoinRequests(group, consumed)
}

func (c *Coordinator) ListJoinRequestsPage(group string, after, before int64, limit int) ([]JoinRequest, error) {
	return c.storage.ListJoinRequestsPage(group, after, before, limit)
}

func (c *Coordinator) LastJoinRequestSequence(group string) (int64, error) {
	return c.storage.LastJoinRequestSequence(group)
}

func (c *Coordinator) SnapshotJoinRequestSequences(groups []string) (map[string]int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sequences := make(map[string]int64, len(groups))
	for _, group := range groups {
		sequence, err := c.storage.LastJoinRequestSequence(group)
		if err != nil {
			return nil, err
		}
		sequences[group] = sequence
	}
	return sequences, nil
}

func (c *Coordinator) PostGroupMessage(group string, bytes []byte) (GroupMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return GroupMessage{}, ErrSubscriptionClosed
	}
	record, err := c.storage.AppendGroupMessage(group, bytes, c.now())
	if err != nil {
		return GroupMessage{}, err
	}
	for sub := range c.subscribers {
		if _, ok := sub.last[group]; !ok || record.Cursor <= sub.last[group] {
			continue
		}
		if !c.reserveLocked(sub, len(record.Bytes)) {
			continue
		}
		if sub.replaying {
			sub.buffer = append(sub.buffer, record)
		} else if !c.pushLiveLocked(sub, record) {
			c.abortLocked(sub, true)
		}
	}
	return record, nil
}

// FetchGroupMessages returns one group's records after its group-scoped cursor.
func (c *Coordinator) FetchGroupMessages(input FetchGroupMessagesInput) ([]GroupMessage, error) {
	return c.storage.FetchGroupMessages(input.GroupID, cursorOrZero(input.AfterCursor))
}

// FetchManyGroupMessages concatenates group-scoped reads in input order.
func (c *Coordinator) FetchManyGroupMessages(groups []FetchGroupMessagesInput) ([]GroupMessage, error) {
	messages := make([]GroupMessage, 0)
	for _, input := range groups {
		records, err := c.FetchGroupMessages(input)
		if err != nil {
			return nil, err
		}
		messages = append(messages, records...)
	}
	return messages, nil
}

func (c *Coordinator) ListGroupMessagesPage(group string, after, before int64, limit int) ([]GroupMessage, error) {
	return c.storage.ListGroupMessagesPage(group, after, before, limit)
}

func (c *Coordinator) SnapshotGroupCursors(groups []string) (map[string]int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cursors := make(map[string]int64, len(groups))
	for _, group := range groups {
		cursor, err := c.storage.LastGroupCursor(group)
		if err != nil {
			return nil, err
		}
		cursors[group] = cursor
	}
	return cursors, nil
}

// Subscription merges a bounded replay with live messages from multiple
// groups. Only Next drains unread bytes; slow consumers are disconnected.
type Subscription struct {
	coordinator *Coordinator
	messages    chan GroupMessage
	done        chan struct{}
	last        map[string]int64
	highWater   map[string]int64
	groups      []FetchGroupMessagesInput
	buffer      []GroupMessage
	unreadBytes int
	replaying   bool
	aborted     bool
}

func (c *Coordinator) SubscribeMany(groups []FetchGroupMessagesInput) (*Subscription, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, ErrSubscriptionClosed
	}
	sub := &Subscription{
		coordinator: c, messages: make(chan GroupMessage, subscriptionQueueSize),
		done: make(chan struct{}), groups: make([]FetchGroupMessagesInput, 0, len(groups)),
		highWater: make(map[string]int64), last: make(map[string]int64), replaying: true,
	}
	groupIndex := make(map[string]int, len(groups))
	for _, group := range groups {
		after := cursorOrZero(group.AfterCursor)
		if group.GroupID == "" || after < 0 {
			return nil, errors.New("invalid subscription cursor or group")
		}
		normalized := FetchGroupMessagesInput{GroupID: group.GroupID, AfterCursor: &after}
		if index, seen := groupIndex[group.GroupID]; seen {
			// Keep the first group position but mirror Rust's last-cursor-wins
			// behavior for repeated registrations.
			sub.groups[index] = normalized
			sub.last[group.GroupID] = after
			continue
		}
		cursor, err := c.storage.LastGroupCursor(group.GroupID)
		if err != nil {
			return nil, err
		}
		groupIndex[group.GroupID] = len(sub.groups)
		sub.groups = append(sub.groups, normalized)
		sub.last[group.GroupID] = after
		sub.highWater[group.GroupID] = cursor
	}
	c.subscribers[sub] = struct{}{}
	c.replayWG.Add(1)
	go func() {
		defer c.replayWG.Done()
		c.replay(sub)
	}()
	return sub, nil
}

// SubscribeGroupMessages provides the single-group coordinator contract.
func (c *Coordinator) SubscribeGroupMessages(input FetchGroupMessagesInput) (*Subscription, error) {
	return c.SubscribeMany([]FetchGroupMessagesInput{input})
}

// GetActiveSubscriptionCount returns the number of registered subscriptions,
// counting a multi-group stream once.
func (c *Coordinator) GetActiveSubscriptionCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.subscribers)
}

func (c *Coordinator) reserveLocked(sub *Subscription, bytes int) bool {
	if sub.unreadBytes > c.maxBytes-bytes {
		c.abortLocked(sub, true)
		return false
	}
	sub.unreadBytes += bytes
	return true
}

func (c *Coordinator) pushLiveLocked(sub *Subscription, record GroupMessage) bool {
	select {
	case sub.messages <- record:
		sub.last[record.GroupID] = record.Cursor
		return true
	default:
		return false
	}
}

func (c *Coordinator) abortLocked(sub *Subscription, tooFarBehind bool) {
	if _, ok := c.subscribers[sub]; ok {
		delete(c.subscribers, sub)
		sub.aborted = tooFarBehind
		close(sub.done)
		sub.buffer = nil
	}
}

func (c *Coordinator) replay(sub *Subscription) {
	for _, group := range sub.groups {
		next := cursorOrZero(group.AfterCursor)
		upper := sub.highWater[group.GroupID]
		for next < upper {
			records, err := c.storage.ListGroupMessagesPage(group.GroupID, next, upper+1, replayBatchSize)
			if err != nil || len(records) == 0 {
				sub.Abort()
				return
			}
			for _, record := range records {
				next = record.Cursor
				if !c.enqueueReplay(sub, record, false) {
					return
				}
			}
		}
	}
	for {
		c.mu.Lock()
		if _, ok := c.subscribers[sub]; !ok {
			c.mu.Unlock()
			return
		}
		if len(sub.buffer) == 0 {
			sub.replaying = false
			c.mu.Unlock()
			return
		}
		record := sub.buffer[0]
		sub.buffer[0] = GroupMessage{}
		sub.buffer = sub.buffer[1:]
		c.mu.Unlock()
		if !c.enqueueReplay(sub, record, true) {
			return
		}
	}
}

func (c *Coordinator) enqueueReplay(sub *Subscription, record GroupMessage, reserved bool) bool {
	c.mu.Lock()
	if _, ok := c.subscribers[sub]; !ok {
		c.mu.Unlock()
		return false
	}
	if record.Cursor <= sub.last[record.GroupID] {
		if reserved {
			sub.unreadBytes -= len(record.Bytes)
		}
		c.mu.Unlock()
		return true
	}
	if !reserved && !c.reserveLocked(sub, len(record.Bytes)) {
		c.mu.Unlock()
		return false
	}
	sub.last[record.GroupID] = record.Cursor
	c.mu.Unlock()
	select {
	case sub.messages <- record:
		return true
	case <-sub.done:
		return false
	}
}

// Next blocks until a record arrives, the caller cancels, or the coordinator
// disconnects this subscription. The caller must call Abort when finished.
func (sub *Subscription) Next(ctx context.Context) (GroupMessage, error) {
	select {
	case <-sub.done:
		return GroupMessage{}, ErrSubscriptionClosed
	default:
	}
	select {
	case <-sub.done:
		return GroupMessage{}, ErrSubscriptionClosed
	case <-ctx.Done():
		return GroupMessage{}, ctx.Err()
	case record := <-sub.messages:
		c := sub.coordinator
		c.mu.Lock()
		sub.unreadBytes -= len(record.Bytes)
		c.mu.Unlock()
		return record, nil
	}
}

func (sub *Subscription) Abort() {
	c := sub.coordinator
	c.mu.Lock()
	c.abortLocked(sub, false)
	c.mu.Unlock()
}

func (sub *Subscription) IsAborted() bool {
	c := sub.coordinator
	c.mu.Lock()
	defer c.mu.Unlock()
	return sub.aborted
}

func (sub *Subscription) Done() <-chan struct{} { return sub.done }
