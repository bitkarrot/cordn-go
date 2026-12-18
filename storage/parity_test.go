package storage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	cordn "github.com/Cordn-msg/cordn-go"
)

type storageFactory struct {
	name string
	open func(*testing.T) cordn.Storage
}

func runStorageParity(t *testing.T, test func(*testing.T, cordn.Storage)) {
	t.Helper()
	factories := []storageFactory{
		{
			name: "sqlite",
			open: func(t *testing.T) cordn.Storage {
				t.Helper()
				store, err := Open(filepath.Join(t.TempDir(), "parity.sqlite"), Full)
				if err != nil {
					t.Fatal(err)
				}
				return store
			},
		},
		{
			name: "memory",
			open: func(*testing.T) cordn.Storage { return NewMemory() },
		},
	}
	for _, factory := range factories {
		t.Run(factory.name, func(t *testing.T) {
			store := factory.open(t)
			t.Cleanup(func() { _ = store.Close() })
			test(t, store)
		})
	}
}

func TestStorageParityKeyPackages(t *testing.T) {
	runStorageParity(t, func(t *testing.T, store cordn.Storage) {
		publish := func(identity, ref string, lastResort bool) {
			t.Helper()
			_, err := store.PublishKeyPackage(cordn.KeyPackage{
				StablePubkey: identity, Ref: ref, Bytes: []byte(ref),
				LastResort: lastResort, PublishedAt: int64(len(ref)),
				PublicationEvent: json.RawMessage(`{"id":"signed"}`),
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		publish("alice", "a-regular-1", false)
		publish("bob", "b-regular", false)
		publish("alice", "a-last-1", true)
		publish("alice", "a-regular-2", false)
		publish("alice", "a-last-2", true)

		alice, err := store.ListKeyPackages("alice")
		if err != nil || len(alice) != 4 ||
			alice[0].Ref != "a-regular-1" || alice[1].Ref != "a-last-1" ||
			alice[2].Ref != "a-regular-2" || alice[3].Ref != "a-last-2" {
			t.Fatalf("identity insertion order: %+v %v", alice, err)
		}
		alice[0].Bytes[0] = 'x'
		alice[0].PublicationEvent[0] = 'x'
		alice, err = store.ListKeyPackages("alice")
		if err != nil || alice[0].Bytes[0] != 'a' || alice[0].PublicationEvent[0] != '{' {
			t.Fatalf("key-package read exposed mutable storage: %+v %v", alice, err)
		}
		all, err := store.ListAllKeyPackages(nil)
		if err != nil || len(all) != 5 ||
			all[0].Ref != "a-regular-1" || all[1].Ref != "b-regular" ||
			all[2].Ref != "a-last-1" || all[3].Ref != "a-regular-2" ||
			all[4].Ref != "a-last-2" {
			t.Fatalf("global insertion order: %+v %v", all, err)
		}
		filtered, err := store.ListAllKeyPackages([]string{"bob"})
		if err != nil || len(filtered) != 1 || filtered[0].Ref != "b-regular" {
			t.Fatalf("identity filter: %+v %v", filtered, err)
		}
		empty, err := store.ListAllKeyPackages([]string{})
		if err != nil || empty == nil || len(empty) != 0 {
			t.Fatalf("empty identity filter: %+v %v", empty, err)
		}
		if _, err := store.ListKeyPackagesPage(0, 1, nil, -1, false); err == nil {
			t.Fatal("negative key-package page size was accepted")
		}

		before, err := store.LastKeyPackageSequence()
		if err != nil {
			t.Fatal(err)
		}
		page, err := store.ListKeyPackagesPage(0, before+1, []string{"alice"}, 2, true)
		if err != nil || len(page) != 2 || page[0].Ref != "a-last-2" || page[1].Ref != "a-regular-2" {
			t.Fatalf("newest-first metadata page: %+v %v", page, err)
		}
		removed, err := store.RemoveKeyPackage("a-last-2")
		if err != nil || removed == nil || removed.Ref != "a-last-2" {
			t.Fatalf("remove last resort: %+v %v", removed, err)
		}
		publish("alice", "a-after-snapshot", false)
		continuation, err := store.ListKeyPackagesPage(0, before+1, []string{"alice"}, 10, true)
		if err != nil || len(continuation) != 3 ||
			continuation[0].Ref != "a-regular-2" ||
			continuation[1].Ref != "a-last-1" ||
			continuation[2].Ref != "a-regular-1" {
			t.Fatalf("deletion-safe snapshot page: %+v %v", continuation, err)
		}
		exact, err := store.ConsumeKeyPackage("b-regular")
		if err != nil || exact == nil || exact.Ref != "b-regular" {
			t.Fatalf("consume by exact ordinary ref: %+v %v", exact, err)
		}
		if remaining, err := store.GetKeyPackage("b-regular"); err != nil || remaining != nil {
			t.Fatalf("exact ordinary package was not removed: %+v %v", remaining, err)
		}
		if _, err := store.RemoveKeyPackage("a-after-snapshot"); err != nil {
			t.Fatal(err)
		}

		first, err := store.ConsumeKeyPackage("alice")
		if err != nil || first == nil || first.Ref != "a-regular-1" {
			t.Fatalf("ordinary FIFO consume: %+v %v", first, err)
		}
		second, err := store.ConsumeKeyPackage("alice")
		if err != nil || second == nil || second.Ref != "a-regular-2" {
			t.Fatalf("ordinary packages precede last resort: %+v %v", second, err)
		}
		last, err := store.ConsumeKeyPackage("alice")
		if err != nil || last == nil || last.Ref != "a-last-1" {
			t.Fatalf("last-resort identity consume: %+v %v", last, err)
		}
		again, err := store.ConsumeKeyPackage("a-last-1")
		if err != nil || again == nil || again.Ref != "a-last-1" {
			t.Fatalf("last-resort ref consume: %+v %v", again, err)
		}
		remaining, err := store.GetKeyPackage("a-last-1")
		if err != nil || remaining == nil {
			t.Fatalf("last-resort package was consumed: %+v %v", remaining, err)
		}
		if _, err := store.PublishKeyPackage(cordn.KeyPackage{
			StablePubkey: "alice", Ref: "a-last-1",
			PublicationEvent: json.RawMessage(`{"id":"duplicate"}`),
		}); err == nil {
			t.Fatal("duplicate package reference was accepted")
		}
		removedLastResort, err := store.RemoveKeyPackage("a-last-1")
		if err != nil || removedLastResort == nil || removedLastResort.Ref != "a-last-1" {
			t.Fatalf("explicit last-resort removal: %+v %v", removedLastResort, err)
		}
		if remaining, err := store.GetKeyPackage("a-last-1"); err != nil || remaining != nil {
			t.Fatalf("explicitly removed last-resort package remains: %+v %v", remaining, err)
		}
		if _, err := store.PublishKeyPackage(cordn.KeyPackage{
			StablePubkey: "alice", Ref: "invalid-event",
			PublicationEvent: json.RawMessage(`{`),
		}); err == nil {
			t.Fatal("invalid publication JSON was accepted")
		}
	})
}

func TestStorageParityWelcomeAcknowledgmentsAndPages(t *testing.T) {
	runStorageParity(t, func(t *testing.T, store cordn.Storage) {
		cursor := int64(42)
		first, err := store.StoreWelcome(cordn.Welcome{
			TargetPubkey: "bob", KeyPackageRef: "kp-1", Bytes: []byte{0, 0xff},
			CreatedAt: 10, JoinAfterCursor: &cursor,
		})
		if err != nil {
			t.Fatal(err)
		}
		second, err := store.StoreWelcome(cordn.Welcome{
			TargetPubkey: "bob", KeyPackageRef: "kp-2", Bytes: []byte{2}, CreatedAt: 11,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.StoreWelcome(cordn.Welcome{
			TargetPubkey: "carol", KeyPackageRef: "kp-3", Bytes: []byte{3}, CreatedAt: 10,
		}); err != nil {
			t.Fatal(err)
		}

		first.Bytes[0] = 9
		if first.JoinAfterCursor == nil || *first.JoinAfterCursor != 42 {
			t.Fatalf("join cursor changed: %+v", first)
		}
		pending, err := store.FetchWelcomes("bob", nil)
		if err != nil || len(pending) != 2 || !bytes.Equal(pending[0].Bytes, []byte{0, 0xff}) ||
			pending[0].JoinAfterCursor == nil || *pending[0].JoinAfterCursor != 42 ||
			pending[1].JoinAfterCursor != nil {
			t.Fatalf("welcome round trip: %+v %v", pending, err)
		}
		pending[0].Bytes[0] = 8
		pendingAgain, err := store.FetchWelcomes("bob", nil)
		if err != nil || len(pendingAgain) != 2 || pendingAgain[0].Bytes[0] != 0 {
			t.Fatalf("observing/mutating welcome changed storage: %+v %v", pendingAgain, err)
		}

		highWater, err := store.LastWelcomeSequence("bob")
		if err != nil || highWater < second.Sequence {
			t.Fatalf("welcome high-water mark: %d %v", highWater, err)
		}
		third, err := store.StoreWelcome(cordn.Welcome{
			TargetPubkey: "bob", KeyPackageRef: "kp-3", Bytes: []byte{3}, CreatedAt: 12,
		})
		if err != nil || third.Sequence <= highWater {
			t.Fatalf("welcome inserted after snapshot: %+v %v", third, err)
		}
		page, err := store.ListWelcomesPage("bob", first.Sequence, highWater+1, 10)
		if err != nil || len(page) != 1 || page[0].KeyPackageRef != "kp-2" {
			t.Fatalf("welcome page: %+v %v", page, err)
		}
		if _, err := store.ListWelcomesPage("bob", 0, highWater+1, -1); err == nil {
			t.Fatal("negative welcome page size was accepted")
		}

		remaining, err := store.FetchWelcomes("bob", []cordn.WelcomeRef{{
			KeyPackageRef: "kp-1", CreatedAt: 10,
		}})
		if err != nil || len(remaining) != 2 ||
			remaining[0].KeyPackageRef != "kp-2" || remaining[1].KeyPackageRef != "kp-3" {
			t.Fatalf("acknowledgment scope: %+v %v", remaining, err)
		}
		carol, err := store.FetchWelcomes("carol", []cordn.WelcomeRef{{
			KeyPackageRef: "kp-1", CreatedAt: 10,
		}})
		if err != nil || len(carol) != 1 || carol[0].KeyPackageRef != "kp-3" {
			t.Fatalf("cross-identity ack removed welcome: %+v %v", carol, err)
		}
		if err := store.AckWelcomes("bob", []cordn.WelcomeRef{{
			KeyPackageRef: "kp-2", CreatedAt: 11,
		}, {
			KeyPackageRef: "kp-3", CreatedAt: 12,
		}}); err != nil {
			t.Fatal(err)
		}
		remaining, err = store.FetchWelcomes("bob", nil)
		if err != nil || len(remaining) != 0 {
			t.Fatalf("explicit acknowledgment did not retire row: %+v %v", remaining, err)
		}

		cleaner := store.(interface {
			DeleteExpired(int64) (int64, int64, error)
		})
		expired, joins, err := cleaner.DeleteExpired(11)
		if err != nil || expired != 1 || joins != 0 {
			t.Fatalf("welcome age cleanup: welcomes=%d joins=%d err=%v", expired, joins, err)
		}
	})
}

func TestStorageParityJoinRequestsRefreshAndScope(t *testing.T) {
	runStorageParity(t, func(t *testing.T, store cordn.Storage) {
		first, err := store.StoreJoinRequest(cordn.JoinRequest{
			GroupID: "group-a", RequesterPubkey: "alice",
			KeyPackageRef: "kp-old", CreatedAt: 10,
		})
		if err != nil {
			t.Fatal(err)
		}
		refreshed, err := store.StoreJoinRequest(cordn.JoinRequest{
			GroupID: "group-a", RequesterPubkey: "alice",
			KeyPackageRef: "kp-new", CreatedAt: 11,
		})
		if err != nil || refreshed.Sequence != first.Sequence ||
			refreshed.KeyPackageRef != "kp-new" || refreshed.CreatedAt != 11 {
			t.Fatalf("re-request refresh: first=%+v refreshed=%+v err=%v", first, refreshed, err)
		}
		for _, record := range []cordn.JoinRequest{
			{GroupID: "group-a", RequesterPubkey: "erin", KeyPackageRef: "kp-erin", CreatedAt: 12},
			{GroupID: "group-b", RequesterPubkey: "bob", KeyPackageRef: "kp-b", CreatedAt: 20},
			{GroupID: "group-c", RequesterPubkey: "carol", KeyPackageRef: "kp-c", CreatedAt: 30},
		} {
			if _, err := store.StoreJoinRequest(record); err != nil {
				t.Fatal(err)
			}
		}
		observed, err := store.FetchJoinRequests("group-a", []cordn.JoinRequestRef{{
			RequesterPubkey: "alice", CreatedAt: 10,
		}})
		if err != nil || len(observed) != 2 || observed[0].KeyPackageRef != "kp-new" {
			t.Fatalf("stale ack removed refreshed request: %+v %v", observed, err)
		}
		observed, err = store.FetchJoinRequests("group-a", nil)
		if err != nil || len(observed) != 2 || observed[0].KeyPackageRef != "kp-new" {
			t.Fatalf("observing a join request drained it: %+v %v", observed, err)
		}
		groups, err := store.FetchManyJoinRequests(
			[]string{"group-b", "group-a"},
			[]cordn.JoinRequestWithGroupRef{
				{GroupID: "group-a", RequesterPubkey: "alice", CreatedAt: 11},
				{GroupID: "group-c", RequesterPubkey: "carol", CreatedAt: 30},
			},
		)
		if err != nil || len(groups) != 2 ||
			groups[0].GroupID != "group-b" || groups[1].GroupID != "group-a" ||
			groups[1].RequesterPubkey != "erin" {
			t.Fatalf("multi-group fetch/ack scope: %+v %v", groups, err)
		}
		singleGroup, err := store.FetchJoinRequests("group-a", []cordn.JoinRequestRef{{
			RequesterPubkey: "alice", CreatedAt: 11,
		}})
		if err != nil || len(singleGroup) != 1 || singleGroup[0].RequesterPubkey != "erin" {
			t.Fatalf("single-group acknowledgment: %+v %v", singleGroup, err)
		}
		unrequested, err := store.FetchJoinRequests("group-c", nil)
		if err != nil || len(unrequested) != 1 || unrequested[0].RequesterPubkey != "carol" {
			t.Fatalf("unrequested group was acknowledged: %+v %v", unrequested, err)
		}
		if empty, err := store.FetchManyJoinRequests(nil, nil); err != nil || empty == nil || len(empty) != 0 {
			t.Fatalf("empty multi-group fetch: %+v %v", empty, err)
		}

		before, err := store.LastJoinRequestSequence("group-c")
		if err != nil || before <= 0 {
			t.Fatalf("join-request high-water mark: %d %v", before, err)
		}
		if _, err := store.StoreJoinRequest(cordn.JoinRequest{
			GroupID: "group-c", RequesterPubkey: "dave", KeyPackageRef: "kp-d", CreatedAt: 40,
		}); err != nil {
			t.Fatal(err)
		}
		page, err := store.ListJoinRequestsPage("group-c", 0, before+1, 10)
		if err != nil || len(page) != 1 || page[0].RequesterPubkey != "carol" {
			t.Fatalf("join-request page: %+v %v", page, err)
		}
		if _, err := store.ListJoinRequestsPage("group-c", 0, before+1, -1); err == nil {
			t.Fatal("negative join-request page size was accepted")
		}

		for i := 0; i < MaxPendingJoinRequestsPerGroup-1; i++ {
			if _, err := store.StoreJoinRequest(cordn.JoinRequest{
				GroupID: "cap", RequesterPubkey: fmt.Sprintf("user-%03d", i),
				KeyPackageRef: "kp", CreatedAt: int64(i),
			}); err != nil {
				t.Fatalf("insert %d at cap: %v", i, err)
			}
		}
		if _, err := store.StoreJoinRequest(cordn.JoinRequest{
			GroupID: "cap", RequesterPubkey: "existing", KeyPackageRef: "old", CreatedAt: 50,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := store.StoreJoinRequest(cordn.JoinRequest{
			GroupID: "cap", RequesterPubkey: "overflow", KeyPackageRef: "kp", CreatedAt: 51,
		}); err != cordn.ErrTooManyJoinRequests {
			t.Fatalf("pending-request cap error: %v", err)
		}
		if updated, err := store.StoreJoinRequest(cordn.JoinRequest{
			GroupID: "cap", RequesterPubkey: "existing", KeyPackageRef: "new", CreatedAt: 52,
		}); err != nil || updated.KeyPackageRef != "new" {
			t.Fatalf("refresh at capacity: %+v %v", updated, err)
		}
		if err := store.AckJoinRequests("cap", []cordn.JoinRequestRef{{
			RequesterPubkey: "existing", CreatedAt: 52,
		}}); err != nil {
			t.Fatal(err)
		}
		if retried, err := store.StoreJoinRequest(cordn.JoinRequest{
			GroupID: "cap", RequesterPubkey: "existing", KeyPackageRef: "re-requested", CreatedAt: 53,
		}); err != nil || retried.KeyPackageRef != "re-requested" {
			t.Fatalf("new request after consume: %+v %v", retried, err)
		}
	})
}

func TestStorageParityGroupMessagesAndRetention(t *testing.T) {
	runStorageParity(t, func(t *testing.T, store cordn.Storage) {
		input := []byte{0, 0xff, 1}
		first, err := store.AppendGroupMessage("alpha", input, 100)
		if err != nil {
			t.Fatal(err)
		}
		input[0] = 9
		if first.Cursor != 1 || !bytes.Equal(first.Bytes, []byte{0, 0xff, 1}) {
			t.Fatalf("append aliased input bytes: %+v", first)
		}
		first.Bytes[1] = 8
		second, err := store.AppendGroupMessage("alpha", []byte{2}, 101)
		if err != nil {
			t.Fatal(err)
		}
		other, err := store.AppendGroupMessage("beta", []byte{3}, 102)
		if err != nil || second.Cursor != 2 || other.Cursor != 1 {
			t.Fatalf("per-group cursors: second=%+v other=%+v err=%v", second, other, err)
		}

		messages, err := store.FetchGroupMessages("alpha", 0)
		if err != nil || len(messages) != 2 || messages[0].Cursor != 1 ||
			!bytes.Equal(messages[0].Bytes, []byte{0, 0xff, 1}) {
			t.Fatalf("opaque message round trip: %+v %v", messages, err)
		}
		messages[0].Bytes[0] = 7
		after, err := store.FetchGroupMessages("alpha", 1)
		if err != nil || len(after) != 1 || after[0].Cursor != 2 {
			t.Fatalf("group-scoped after cursor: %+v %v", after, err)
		}
		otherAfter, err := store.FetchGroupMessages("beta", 1)
		if err != nil || otherAfter == nil || len(otherAfter) != 0 {
			t.Fatalf("same cursor on another group was not group-scoped: %+v %v", otherAfter, err)
		}
		limited, err := store.FetchGroupMessagesLimit("alpha", 0, 1)
		if err != nil || len(limited) != 1 || limited[0].Cursor != 1 {
			t.Fatalf("bounded message fetch: %+v %v", limited, err)
		}
		zero, err := store.FetchGroupMessagesLimit("alpha", 0, 0)
		if err != nil || zero == nil || len(zero) != 0 {
			t.Fatalf("zero-limit message fetch: %+v %v", zero, err)
		}
		if _, err := store.FetchGroupMessagesLimit("alpha", 0, -1); err == nil {
			t.Fatal("negative message limit was accepted")
		}
		page, err := store.ListGroupMessagesPage("alpha", 0, 2, 10)
		if err != nil || len(page) != 1 || page[0].Cursor != 1 {
			t.Fatalf("exclusive message page: %+v %v", page, err)
		}
		if _, err := store.ListGroupMessagesPage("alpha", 0, 2, -1); err == nil {
			t.Fatal("negative group-message page size was accepted")
		}
		last, err := store.LastGroupCursor("alpha")
		if err != nil || last != 2 {
			t.Fatalf("last group cursor: %d %v", last, err)
		}

		for _, createdAt := range []int64{10, 11, 12} {
			ref := fmt.Sprintf("at-%d", createdAt)
			if _, err := store.StoreWelcome(cordn.Welcome{
				TargetPubkey: "target", KeyPackageRef: ref, Bytes: []byte(ref),
				CreatedAt: createdAt,
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := store.StoreJoinRequest(cordn.JoinRequest{
				GroupID: "alpha", RequesterPubkey: ref, KeyPackageRef: ref, CreatedAt: createdAt,
			}); err != nil {
				t.Fatal(err)
			}
		}
		cleaner := store.(interface {
			DeleteExpired(int64) (int64, int64, error)
		})
		if welcomes, joins, err := cleaner.DeleteExpired(0); err != nil || welcomes != 0 || joins != 0 {
			t.Fatalf("nonpositive retention: welcomes=%d joins=%d err=%v", welcomes, joins, err)
		}
		welcomesDeleted, joinsDeleted, err := cleaner.DeleteExpired(11)
		if err != nil || welcomesDeleted != 1 || joinsDeleted != 1 {
			t.Fatalf("strict retention boundary: welcomes=%d joins=%d err=%v",
				welcomesDeleted, joinsDeleted, err)
		}
		stillWelcome, err := store.FetchWelcomes("target", nil)
		if err != nil || len(stillWelcome) != 2 ||
			stillWelcome[0].CreatedAt != 11 || stillWelcome[1].CreatedAt != 12 {
			t.Fatalf("welcome retention boundary: %+v %v", stillWelcome, err)
		}
		stillJoin, err := store.FetchJoinRequests("alpha", nil)
		if err != nil || len(stillJoin) != 2 ||
			stillJoin[0].CreatedAt != 11 || stillJoin[1].CreatedAt != 12 {
			t.Fatalf("join retention boundary: %+v %v", stillJoin, err)
		}
		messages, err = store.FetchGroupMessages("alpha", 0)
		if err != nil || len(messages) != 2 {
			t.Fatalf("retention removed group messages: %+v %v", messages, err)
		}
	})
}

func TestStorageParityConcurrentGroupCursors(t *testing.T) {
	runStorageParity(t, func(t *testing.T, store cordn.Storage) {
		const (
			workers = 8
			posts   = 40
		)
		start := make(chan struct{})
		errs := make(chan error, workers)
		var wg sync.WaitGroup
		for worker := 0; worker < workers; worker++ {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				<-start
				for post := 0; post < posts; post++ {
					payload := []byte{byte(worker), byte(post)}
					if _, err := store.AppendGroupMessage(
						"hot", payload, int64(worker*posts+post),
					); err != nil {
						errs <- err
						return
					}
				}
			}(worker)
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}

		records, err := store.FetchGroupMessages("hot", 0)
		if err != nil || len(records) != workers*posts {
			t.Fatalf("concurrent append count=%d err=%v", len(records), err)
		}
		for index, record := range records {
			if record.Cursor != int64(index+1) || record.GroupID != "hot" {
				t.Fatalf("concurrent cursor at %d: %+v", index, record)
			}
		}
		other, err := store.AppendGroupMessage("other", []byte("other"), 1)
		if err != nil || other.Cursor != 1 {
			t.Fatalf("independent group cursor: %+v %v", other, err)
		}
	})
}
