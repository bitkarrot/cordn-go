package cordn_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	cordn "github.com/Cordn-msg/cordn-go"
	"github.com/Cordn-msg/cordn-go/storage"
)

func coordinator(t *testing.T) *cordn.Coordinator {
	t.Helper()
	s, err := storage.Open(":memory:", storage.Normal)
	if err != nil {
		t.Fatal(err)
	}
	c := cordn.NewCoordinator(s, func() int64 { return 1700000000000 })
	t.Cleanup(func() { c.Close() })
	return c
}

func TestCoordinatorInjectedClockAndKeyPackageFIFO(t *testing.T) {
	s, err := storage.Open(":memory:", storage.Normal)
	if err != nil {
		t.Fatal(err)
	}
	now := int64(100)
	c := cordn.NewCoordinator(s, func() int64 {
		now++
		return now
	})
	t.Cleanup(func() { _ = c.Close() })

	for _, ref := range []string{"kp-1", "kp-2"} {
		if _, err := c.PublishKeyPackage("alice", ref, []byte(ref), false, []byte(`{"id":"signed"}`)); err != nil {
			t.Fatal(err)
		}
	}
	listed, err := c.ListKeyPackagesForIdentity("alice")
	if err != nil || len(listed) != 2 ||
		listed[0].Ref != "kp-1" || listed[1].Ref != "kp-2" ||
		listed[0].PublishedAt != 101 || listed[1].PublishedAt != 102 {
		t.Fatalf("injected publication clock/order: %+v %v", listed, err)
	}
	for _, want := range []string{"kp-1", "kp-2"} {
		got, err := c.ConsumeKeyPackage("alice")
		if err != nil || got == nil || got.Ref != want {
			t.Fatalf("consume wants %s: %+v %v", want, got, err)
		}
	}
	if got, err := c.ConsumeKeyPackage("alice"); err != nil || got != nil {
		t.Fatalf("ordinary packages should be exhausted: %+v %v", got, err)
	}
}

type blockingReplayStore struct {
	cordn.Storage
	entered     chan struct{}
	release     chan struct{}
	enterOnce   sync.Once
	releaseOnce sync.Once
	closeCalled chan struct{}
	closeOnce   sync.Once
}

func (s *blockingReplayStore) Close() error {
	if s.closeCalled != nil {
		s.closeOnce.Do(func() { close(s.closeCalled) })
	}
	return s.Storage.Close()
}

func (s *blockingReplayStore) ListGroupMessagesPage(
	group string,
	after, before int64,
	limit int,
) ([]cordn.GroupMessage, error) {
	s.enterOnce.Do(func() { close(s.entered) })
	<-s.release
	return s.Storage.ListGroupMessagesPage(group, after, before, limit)
}

func (s *blockingReplayStore) releaseReplay() {
	s.releaseOnce.Do(func() { close(s.release) })
}

func TestWelcomeIdempotencyAndExplicitAck(t *testing.T) {
	c := coordinator(t)
	cursor := int64(42)
	first, err := c.StoreWelcome("bob", "ref", []byte{0, 0xff}, &cursor)
	if err != nil {
		t.Fatal(err)
	}
	same, err := c.StoreWelcome("bob", "ref", []byte{0, 0xff}, &cursor)
	if err != nil || same.Sequence != first.Sequence {
		t.Fatalf("duplicate welcome: %+v %v", same, err)
	}
	second, err := c.StoreWelcome("bob", "ref", []byte{1}, &cursor)
	if err != nil || second.CreatedAt != first.CreatedAt+1 {
		t.Fatalf("new welcome for same ref: %+v %v", second, err)
	}
	pending, err := c.FetchWelcomes("bob", []cordn.WelcomeRef{{KeyPackageRef: "ref", CreatedAt: first.CreatedAt}})
	if err != nil || len(pending) != 1 || pending[0].Sequence != second.Sequence {
		t.Fatalf("explicit ack: %+v %v", pending, err)
	}
}

func TestFetchSingleAndManyGroupMessagesPreserveIndependentCursors(t *testing.T) {
	c := coordinator(t)
	for i := range 3 {
		if _, err := c.PostGroupMessage("limited", []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.PostGroupMessage("other", []byte("other")); err != nil {
		t.Fatal(err)
	}
	after := int64(1)
	single, err := c.FetchGroupMessages(cordn.FetchGroupMessagesInput{
		GroupID: "limited", AfterCursor: &after,
	})
	if err != nil || len(single) != 2 || single[0].Cursor != 2 || single[1].Cursor != 3 {
		t.Fatalf("single-group fetch: %+v %v", single, err)
	}
	all, err := c.FetchGroupMessages(cordn.FetchGroupMessagesInput{GroupID: "limited"})
	if err != nil || len(all) != 3 {
		t.Fatalf("single-group default cursor: %+v %v", all, err)
	}
	messages, err := c.FetchManyGroupMessages([]cordn.FetchGroupMessagesInput{
		{GroupID: "limited", AfterCursor: &after},
		{GroupID: "other"},
	})
	if err != nil || len(messages) != 3 ||
		messages[0].GroupID != "limited" || messages[0].Cursor != 2 ||
		messages[1].GroupID != "limited" || messages[1].Cursor != 3 ||
		messages[2].GroupID != "other" || messages[2].Cursor != 1 {
		t.Fatalf("independent multi-group cursors: %+v %v", messages, err)
	}
	empty, err := c.FetchManyGroupMessages(nil)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty multi-group fetch: %+v %v", empty, err)
	}
}

func TestMemoryCoordinatorFetchAndSubscriptionParity(t *testing.T) {
	c := cordn.NewCoordinator(storage.NewMemory(), nil)
	t.Cleanup(func() { _ = c.Close() })
	for _, message := range []struct {
		group string
		bytes string
	}{
		{"alpha", "alpha-1"},
		{"beta", "beta-1"},
		{"alpha", "alpha-2"},
		{"beta", "beta-2"},
	} {
		if _, err := c.PostGroupMessage(message.group, []byte(message.bytes)); err != nil {
			t.Fatal(err)
		}
	}

	after := int64(1)
	messages, err := c.FetchManyGroupMessages([]cordn.FetchGroupMessagesInput{
		{GroupID: "beta", AfterCursor: &after},
		{GroupID: "alpha", AfterCursor: &after},
	})
	if err != nil || len(messages) != 2 ||
		messages[0].GroupID != "beta" || messages[0].Cursor != 2 ||
		messages[1].GroupID != "alpha" || messages[1].Cursor != 2 {
		t.Fatalf("memory multi-group fetch ordering: %+v %v", messages, err)
	}

	sub, err := c.SubscribeMany([]cordn.FetchGroupMessagesInput{
		{GroupID: "alpha", AfterCursor: &after},
		{GroupID: "beta", AfterCursor: &after},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Abort()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, want := range []struct {
		group  string
		cursor int64
	}{
		{"alpha", 2},
		{"beta", 2},
	} {
		record, err := sub.Next(ctx)
		if err != nil || record.GroupID != want.group || record.Cursor != want.cursor {
			t.Fatalf("memory subscription backlog wants %+v: got %+v err=%v", want, record, err)
		}
	}
	if _, err := c.PostGroupMessage("alpha", []byte("live")); err != nil {
		t.Fatal(err)
	}
	record, err := sub.Next(ctx)
	if err != nil || record.GroupID != "alpha" || record.Cursor != 3 || string(record.Bytes) != "live" {
		t.Fatalf("memory subscription live message: %+v %v", record, err)
	}
}

func TestSubscriptionBuffersLiveMessagesUntilBacklogReplayCompletes(t *testing.T) {
	base, err := storage.Open(":memory:", storage.Normal)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := base.AppendGroupMessage("g", []byte("backlog"), 1); err != nil {
		t.Fatal(err)
	}
	blocked := &blockingReplayStore{
		Storage: base, entered: make(chan struct{}), release: make(chan struct{}),
	}
	c := cordn.NewCoordinator(blocked, func() int64 { return 2 })
	t.Cleanup(func() { c.Close() })

	sub, err := c.SubscribeGroupMessages(cordn.FetchGroupMessagesInput{GroupID: "g"})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Abort()
	select {
	case <-blocked.entered:
	case <-time.After(time.Second):
		t.Fatal("replay did not reach the controlled storage barrier")
	}
	if _, err := c.PostGroupMessage("g", []byte("live")); err != nil {
		t.Fatal(err)
	}
	blocked.releaseReplay()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for i, want := range []struct {
		cursor int64
		bytes  string
	}{{1, "backlog"}, {2, "live"}} {
		record, err := sub.Next(ctx)
		if err != nil || record.Cursor != want.cursor || string(record.Bytes) != want.bytes {
			t.Fatalf("record %d: %+v %v", i, record, err)
		}
	}
}

func TestCoordinatorCloseWaitsForReplayBeforeClosingStorage(t *testing.T) {
	base, err := storage.Open(":memory:", storage.Normal)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := base.AppendGroupMessage("g", []byte("backlog"), 1); err != nil {
		t.Fatal(err)
	}
	blocked := &blockingReplayStore{
		Storage: base, entered: make(chan struct{}), release: make(chan struct{}),
		closeCalled: make(chan struct{}),
	}
	defer blocked.releaseReplay()
	c := cordn.NewCoordinator(blocked, nil)
	t.Cleanup(func() { _ = c.Close() })

	if _, err := c.SubscribeMany([]cordn.FetchGroupMessagesInput{{GroupID: "g"}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-blocked.entered:
	case <-time.After(time.Second):
		t.Fatal("replay did not reach the controlled storage barrier")
	}

	firstClose := make(chan error, 1)
	go func() { firstClose <- c.Close() }()
	secondClose := make(chan error, 1)
	go func() { secondClose <- c.Close() }()
	time.Sleep(25 * time.Millisecond)
	select {
	case <-blocked.closeCalled:
		t.Fatal("storage closed while a replay iterator was still active")
	default:
	}
	select {
	case err := <-firstClose:
		t.Fatalf("first close returned before replay completed: %v", err)
	default:
	}
	select {
	case err := <-secondClose:
		t.Fatalf("concurrent close returned before the first shutdown completed: %v", err)
	default:
	}

	blocked.releaseReplay()
	for name, result := range map[string]<-chan error{
		"first": firstClose, "second": secondClose,
	} {
		select {
		case err := <-result:
			if err != nil {
				t.Fatalf("%s close: %v", name, err)
			}
		case <-time.After(time.Second):
			t.Fatalf("%s close did not finish after replay exited", name)
		}
	}
	select {
	case <-blocked.closeCalled:
	default:
		t.Fatal("storage was not closed after replay completed")
	}
}

func TestSubscriptionReplaysBeforeLiveWithoutGaps(t *testing.T) {
	c := coordinator(t)
	for i := range 320 {
		if _, err := c.PostGroupMessage("hot", []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if record, err := c.PostGroupMessage("other", []byte("other")); err != nil || record.Cursor != 1 {
		t.Fatalf("independent group cursor: %+v %v", record, err)
	}
	sub, err := c.SubscribeMany([]cordn.FetchGroupMessagesInput{{GroupID: "hot"}, {GroupID: "other"}})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Abort()
	if got := c.GetActiveSubscriptionCount(); got != 1 {
		t.Fatalf("multi-group stream counted as %d active subscriptions", got)
	}
	// Backlog has more than the channel's 256 records. Live posts should
	// buffer and never jump ahead of the backlog or block publication.
	for range 3 {
		if _, err := c.PostGroupMessage("hot", []byte("live")); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for i := range 320 {
		record, err := sub.Next(ctx)
		if err != nil || record.GroupID != "hot" || record.Cursor != int64(i+1) || record.Bytes[0] != byte(i) {
			t.Fatalf("backlog record %d: %+v %v", i, record, err)
		}
	}
	record, err := sub.Next(ctx)
	if err != nil || record.GroupID != "other" || record.Cursor != 1 {
		t.Fatalf("second group backlog: %+v %v", record, err)
	}
	for i := range 3 {
		record, err := sub.Next(ctx)
		if err != nil || record.GroupID != "hot" || record.Cursor != int64(321+i) {
			t.Fatalf("live record %d: %+v %v", i, record, err)
		}
	}
	sub.Abort()
	if _, err := sub.Next(ctx); !errors.Is(err, cordn.ErrSubscriptionClosed) {
		t.Fatalf("aborted subscription: %v", err)
	}
	if got := c.GetActiveSubscriptionCount(); got != 0 {
		t.Fatalf("subscription abort left %d registrations", got)
	}
}

func TestSubscriptionDeduplicatesRepeatedGroups(t *testing.T) {
	c := coordinator(t)
	if _, err := c.PostGroupMessage("g", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PostGroupMessage("g", []byte("two")); err != nil {
		t.Fatal(err)
	}
	after := int64(1)
	sub, err := c.SubscribeMany([]cordn.FetchGroupMessagesInput{
		{GroupID: "g"},
		{GroupID: "g", AfterCursor: &after},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Abort()
	if got := c.GetActiveSubscriptionCount(); got != 1 {
		t.Fatalf("duplicate group registration created %d subscriptions", got)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	record, err := sub.Next(ctx)
	if err != nil || record.Cursor != 2 || string(record.Bytes) != "two" {
		t.Fatalf("last duplicate cursor should win: %+v %v", record, err)
	}
	if _, err := c.PostGroupMessage("g", []byte("live")); err != nil {
		t.Fatal(err)
	}
	record, err = sub.Next(ctx)
	if err != nil || record.Cursor != 3 {
		t.Fatalf("deduplicated live subscription: %+v %v", record, err)
	}
	sub.Abort()
	if got := c.GetActiveSubscriptionCount(); got != 0 {
		t.Fatalf("unsubscribed stream left %d registrations", got)
	}
}

func TestSubscriptionFansOutAndIsolatesGroups(t *testing.T) {
	c := coordinator(t)
	first, err := c.SubscribeMany([]cordn.FetchGroupMessagesInput{{GroupID: "alpha"}})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Abort()
	second, err := c.SubscribeMany([]cordn.FetchGroupMessagesInput{{GroupID: "alpha"}})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Abort()
	other, err := c.SubscribeMany([]cordn.FetchGroupMessagesInput{{GroupID: "beta"}})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Abort()

	posted, err := c.PostGroupMessage("alpha", []byte("alpha"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, sub := range []*cordn.Subscription{first, second} {
		record, err := sub.Next(ctx)
		if err != nil || record.GroupID != "alpha" || record.Cursor != posted.Cursor {
			t.Fatalf("alpha fan-out: %+v %v", record, err)
		}
	}
	short, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stop()
	if record, err := other.Next(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("alpha message leaked into beta subscription: %+v %v", record, err)
	}
	if _, err := c.PostGroupMessage("beta", []byte("beta")); err != nil {
		t.Fatal(err)
	}
	record, err := other.Next(ctx)
	if err != nil || record.GroupID != "beta" || record.Cursor != 1 {
		t.Fatalf("beta delivery: %+v %v", record, err)
	}
}

func TestCoordinatorCloseIsIdempotentAndStopsSubscriptions(t *testing.T) {
	c := coordinator(t)
	sub, err := c.SubscribeMany([]cordn.FetchGroupMessagesInput{{GroupID: "g"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if got := c.GetActiveSubscriptionCount(); got != 0 {
		t.Fatalf("close left %d active subscriptions", got)
	}
	if _, err := c.PostGroupMessage("g", []byte("late")); !errors.Is(err, cordn.ErrSubscriptionClosed) {
		t.Fatalf("post after close: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := sub.Next(ctx); !errors.Is(err, cordn.ErrSubscriptionClosed) {
		t.Fatalf("subscription after close: %v", err)
	}
}

func TestSlowSubscriberDoesNotBlockPublisher(t *testing.T) {
	base, err := storage.Open(":memory:", storage.Normal)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := base.AppendGroupMessage("hot", []byte("backlog"), 1); err != nil {
		t.Fatal(err)
	}
	blocked := &blockingReplayStore{
		Storage: base, entered: make(chan struct{}), release: make(chan struct{}),
	}
	defer blocked.releaseReplay()
	c := cordn.NewCoordinator(blocked, nil)
	t.Cleanup(func() { _ = c.Close() })
	sub, err := c.SubscribeMany([]cordn.FetchGroupMessagesInput{{GroupID: "hot"}})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Abort()
	select {
	case <-blocked.entered:
	case <-time.After(time.Second):
		t.Fatal("replay did not reach the controlled storage barrier")
	}
	start := time.Now()
	for i := range 270 {
		if _, err := c.PostGroupMessage("hot", []byte(fmt.Sprint(i))); err != nil {
			t.Fatal(err)
		}
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("slow subscriber blocked the write path: %v", elapsed)
	}
	blocked.releaseReplay()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i := range 271 {
		record, err := sub.Next(ctx)
		if err != nil {
			t.Fatalf("slow subscriber record %d: %v", i, err)
		}
		wantCursor := int64(i + 1)
		wantBytes := "backlog"
		if i > 0 {
			wantBytes = fmt.Sprint(i - 1)
		}
		if record.GroupID != "hot" || record.Cursor != wantCursor || string(record.Bytes) != wantBytes {
			t.Fatalf("slow subscriber record %d: %+v, want cursor=%d bytes=%q",
				i, record, wantCursor, wantBytes)
		}
	}
}

func TestSubscriptionUnreadByteBudget(t *testing.T) {
	c := coordinator(t)
	sub, err := c.SubscribeMany([]cordn.FetchGroupMessagesInput{{GroupID: "hot"}})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Abort()
	// Post size is bounded in the adapter, not in the core. One oversize
	// record must never leave a subscription with unbounded unread memory.
	if _, err := c.PostGroupMessage("hot", make([]byte, 32<<20+1)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sub.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("unread byte budget did not abort the subscription")
	}
	if !sub.IsAborted() || c.GetActiveSubscriptionCount() != 0 {
		t.Fatal("slow live subscriber was not marked aborted and unregistered")
	}
}

func TestSubscriptionUnreadByteBudgetAbortsReplay(t *testing.T) {
	c := coordinator(t)
	if _, err := c.PostGroupMessage("hot", make([]byte, 32<<20+1)); err != nil {
		t.Fatal(err)
	}
	sub, err := c.SubscribeMany([]cordn.FetchGroupMessagesInput{{GroupID: "hot"}})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Abort()
	select {
	case <-sub.Done():
		if !sub.IsAborted() {
			t.Fatal("replay subscription closed without a slow-consumer abort")
		}
		if got := c.GetActiveSubscriptionCount(); got != 0 {
			t.Fatalf("aborted replay left %d active subscriptions", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("replay unread-byte limit did not abort the subscription")
	}
}
