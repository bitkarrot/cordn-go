package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cordn "github.com/Cordn-msg/cordn-go"
	"github.com/Cordn-msg/cordn-go/internal/mls"
	"github.com/Cordn-msg/cordn-go/storage"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
)

func testAdapter(t *testing.T, abuse AbuseProtectionConfig) (*Adapter, string) {
	t.Helper()
	store, err := storage.Open(":memory:", storage.Normal)
	if err != nil {
		t.Fatal(err)
	}
	coordinator := cordn.NewCoordinator(store, func() int64 { return 1700000000123 })
	adapter := NewAdapter(coordinator, abuse, func() int64 { return 1700000000123 })
	t.Cleanup(func() {
		adapter.Close()
		coordinator.Close()
	})
	secret := nostr.GeneratePrivateKey()
	pubkey, err := nostr.GetPublicKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	return adapter, pubkey
}

func disabledAbuse() AbuseProtectionConfig {
	config := DefaultAbuseProtectionConfig()
	config.RateLimit.Enabled = false
	config.InboundByteRate.Enabled = false
	config.LogRejections = false
	return config
}

func fixtureBytes(t *testing.T, name, pubkey string) ([]byte, bool) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "internal", "mls", "testdata", "key_packages.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Fixtures []struct {
			Name       string `json:"name"`
			BytesHex   string `json:"bytes_hex"`
			LastResort bool   `json:"expected_is_last_resort"`
		} `json:"fixtures"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range manifest.Fixtures {
		if fixture.Name != name {
			continue
		}
		pkg, err := hex.DecodeString(fixture.BytesHex)
		if err != nil {
			t.Fatal(err)
		}
		identity, _, err := mls.Inspect(pkg)
		if err != nil {
			t.Fatal(err)
		}
		replaced := bytes.Replace(pkg, []byte(identity), []byte(pubkey), 1)
		if bytes.Equal(replaced, pkg) {
			t.Fatal("fixture credential identity not found")
		}
		parsedIdentity, lastResort, err := mls.Inspect(replaced)
		if err != nil || parsedIdentity != pubkey {
			t.Fatalf("patched fixture identity=%q err=%v", parsedIdentity, err)
		}
		return replaced, lastResort
	}
	t.Fatalf("fixture %q not found", name)
	return nil, false
}

func signedPublication(t *testing.T, secret, pubkey string) *nostr.Event {
	t.Helper()
	event := &nostr.Event{
		PubKey: pubkey, CreatedAt: nostr.Now(), Kind: contextVMRPC,
		Tags: nostr.Tags{{"p", "server"}}, Content: `{"jsonrpc":"2.0"}`,
	}
	if err := event.Sign(secret); err != nil {
		t.Fatal(err)
	}
	return event
}

func publishFixture(t *testing.T, a *Adapter, secret, pubkey, ref, fixtureName string) PublishKeyPackageOutput {
	t.Helper()
	raw, _ := fixtureBytes(t, fixtureName, pubkey)
	event := signedPublication(t, secret, pubkey)
	out, err := a.PublishKeyPackage(PublishKeyPackageInput{
		Ref: ref, B64: base64.StdEncoding.EncodeToString(raw),
	}, pubkey, event)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPublishBindingAndConsumeReturnsOriginalEvent(t *testing.T) {
	config := disabledAbuse()
	a, _ := testAdapter(t, config)
	secret := nostr.GeneratePrivateKey()
	secretPub, err := nostr.GetPublicKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := fixtureBytes(t, "regular_alice", secretPub)
	payload := PublishKeyPackageInput{Ref: "kp-1", B64: base64.StdEncoding.EncodeToString(raw)}
	otherSecret := nostr.GeneratePrivateKey()
	otherPub, err := nostr.GetPublicKey(otherSecret)
	if err != nil {
		t.Fatal(err)
	}
	event := signedPublication(t, otherSecret, otherPub)
	if _, err := a.PublishKeyPackage(payload, otherPub, event); err == nil || !strings.Contains(err.Error(), errIdentityMismatch) {
		t.Fatalf("credential/caller binding: %v", err)
	}
	event = signedPublication(t, otherSecret, secretPub)
	if _, err := a.PublishKeyPackage(payload, secretPub, event); err == nil ||
		!strings.Contains(err.Error(), errSignerMismatch) {
		t.Fatalf("publication signer/caller binding: %v", err)
	}
	if _, err := a.PublishKeyPackage(payload, secretPub, nil); err == nil || !strings.Contains(err.Error(), errMissingEvent) {
		t.Fatalf("missing publication event: %v", err)
	}
	if _, err := a.PublishKeyPackage(PublishKeyPackageInput{
		Ref: "invalid-base64", B64: "!!!!notbase64!!!!",
	}, secretPub, signedPublication(t, secret, secretPub)); err == nil ||
		!strings.Contains(err.Error(), errInvalidPackage) {
		t.Fatalf("invalid key-package base64: %v", err)
	}
	if _, err := a.PublishKeyPackage(PublishKeyPackageInput{
		Ref: "invalid-bytes", B64: base64.StdEncoding.EncodeToString([]byte{1}),
	}, secretPub, signedPublication(t, secret, secretPub)); err == nil ||
		!strings.Contains(err.Error(), errInvalidPackage) {
		t.Fatalf("invalid key-package bytes: %v", err)
	}

	event = signedPublication(t, secret, secretPub)
	originalID, originalSig := event.ID, event.Sig
	out, err := a.PublishKeyPackage(payload, secretPub, event)
	if err != nil {
		t.Fatal(err)
	}
	if out.Ref != payload.Ref || out.LastResort || out.At != 1700000000123 {
		t.Fatalf("unexpected publication output: %+v", out)
	}
	taken, err := a.ConsumeKeyPackage(ConsumeKeyPackageInput{ID: secretPub}, "ephemeral-caller")
	if err != nil || taken.KeyPackage == nil {
		t.Fatalf("consume: %+v %v", taken, err)
	}
	if taken.KeyPackage.Ref != payload.Ref || taken.KeyPackage.Event.ID != originalID ||
		taken.KeyPackage.Event.Sig != originalSig || taken.KeyPackage.Pubkey != secretPub {
		t.Fatalf("returned event or package changed: %+v", taken.KeyPackage)
	}
	again, err := a.ConsumeKeyPackage(ConsumeKeyPackageInput{ID: secretPub}, "ephemeral-caller")
	if err != nil || again.KeyPackage != nil {
		t.Fatalf("ordinary package should be consumed exactly once: %+v %v", again, err)
	}
}

func TestKeyPackageQuotaAndLastResortEviction(t *testing.T) {
	config := disabledAbuse()
	config.KeyPackageQuota = KeyPackageQuotaConfig{MaxPerIdentity: 4, MaxLastResortPerIdentity: 1}
	a, pubkey := testAdapter(t, config)
	secret := nostr.GeneratePrivateKey()
	pubkey, _ = nostr.GetPublicKey(secret)
	first := publishFixture(t, a, secret, pubkey, "lr-old", "last_resort_bob")
	second := publishFixture(t, a, secret, pubkey, "lr-new", "last_resort_bob")
	if !first.LastResort || !second.LastResort {
		t.Fatal("last-resort fixture wasn't recognized")
	}
	packages, err := a.ListKeyPackages(ListKeyPackagesInput{}, "admin")
	if err != nil || len(packages.KeyPackages) != 1 || packages.KeyPackages[0].Ref != "lr-new" {
		t.Fatalf("last-resort eviction: %+v %v", packages, err)
	}
	if _, err := a.ConsumeKeyPackage(ConsumeKeyPackageInput{ID: pubkey}, "admin"); err != nil {
		t.Fatal(err)
	}
	packages, err = a.ListKeyPackages(ListKeyPackagesInput{}, "admin")
	if err != nil || len(packages.KeyPackages) != 1 || packages.KeyPackages[0].Ref != "lr-new" {
		t.Fatalf("last-resort package should be reusable: %+v %v", packages, err)
	}

	limited := disabledAbuse()
	limited.KeyPackageQuota = KeyPackageQuotaConfig{MaxPerIdentity: 1}
	b, owner := testAdapter(t, limited)
	ownerSecret := nostr.GeneratePrivateKey()
	owner, _ = nostr.GetPublicKey(ownerSecret)
	publishFixture(t, b, ownerSecret, owner, "regular-1", "regular_alice")
	raw, _ := fixtureBytes(t, "regular_alice", owner)
	event := signedPublication(t, ownerSecret, owner)
	if _, err := b.PublishKeyPackage(PublishKeyPackageInput{
		Ref: "regular-2", B64: base64.StdEncoding.EncodeToString(raw),
	}, owner, event); err == nil || err.Error() != errQuota {
		t.Fatalf("regular package quota: %v", err)
	}
}

func TestDuplicateLastResortReferenceDoesNotEvictExistingPackage(t *testing.T) {
	config := disabledAbuse()
	a, _ := testAdapter(t, config)
	secret := nostr.GeneratePrivateKey()
	pubkey, _ := nostr.GetPublicKey(secret)
	publishFixture(t, a, secret, pubkey, "same-ref", "last_resort_bob")
	raw, _ := fixtureBytes(t, "last_resort_bob", pubkey)
	event := signedPublication(t, secret, pubkey)
	if _, err := a.PublishKeyPackage(PublishKeyPackageInput{
		Ref: "same-ref", B64: base64.StdEncoding.EncodeToString(raw),
	}, pubkey, event); err == nil {
		t.Fatal("duplicate reference was accepted")
	}
	record, err := a.coordinator.GetKeyPackage("same-ref")
	if err != nil || record == nil || record.Ref != "same-ref" {
		t.Fatalf("duplicate publication evicted the existing record: %+v %v", record, err)
	}
}

type failingKeyPackageStorage struct {
	cordn.Storage
	fail bool
}

func (s *failingKeyPackageStorage) PublishKeyPackage(record cordn.KeyPackage) (cordn.KeyPackage, error) {
	if s.fail {
		return cordn.KeyPackage{}, errors.New("simulated storage failure")
	}
	return s.Storage.PublishKeyPackage(record)
}

func TestRejectedLastResortReplacementPreservesExistingPackage(t *testing.T) {
	config := disabledAbuse()
	config.KeyPackageQuota = KeyPackageQuotaConfig{MaxPerIdentity: 2, MaxLastResortPerIdentity: 1}
	base, err := storage.Open(":memory:", storage.Normal)
	if err != nil {
		t.Fatal(err)
	}
	store := &failingKeyPackageStorage{Storage: base}
	coordinator := cordn.NewCoordinator(store, func() int64 { return 1700000000123 })
	adapter := NewAdapter(coordinator, config, func() int64 { return 1700000000123 })
	t.Cleanup(func() {
		adapter.Close()
		_ = coordinator.Close()
	})

	secret := nostr.GeneratePrivateKey()
	pubkey, err := nostr.GetPublicKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	publishFixture(t, adapter, secret, pubkey, "existing-last-resort", "last_resort_bob")
	store.fail = true
	raw, _ := fixtureBytes(t, "last_resort_bob", pubkey)
	if _, err := adapter.PublishKeyPackage(PublishKeyPackageInput{
		Ref: "replacement", B64: base64.StdEncoding.EncodeToString(raw),
	}, pubkey, signedPublication(t, secret, pubkey)); err == nil || err.Error() != "simulated storage failure" {
		t.Fatalf("replacement storage error: %v", err)
	}
	record, err := coordinator.GetKeyPackage("existing-last-resort")
	if err != nil || record == nil {
		t.Fatalf("failed replacement removed existing key package: %+v %v", record, err)
	}
}

func TestLastResortPackagesCountTowardTotalQuota(t *testing.T) {
	config := disabledAbuse()
	config.KeyPackageQuota = KeyPackageQuotaConfig{MaxPerIdentity: 2}
	a, pubkey := testAdapter(t, config)
	secret := nostr.GeneratePrivateKey()
	pubkey, err := nostr.GetPublicKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	publishFixture(t, a, secret, pubkey, "regular", "regular_alice")
	publishFixture(t, a, secret, pubkey, "last-resort", "last_resort_bob")

	raw, _ := fixtureBytes(t, "last_resort_bob", pubkey)
	_, err = a.PublishKeyPackage(PublishKeyPackageInput{
		Ref: "over-total", B64: base64.StdEncoding.EncodeToString(raw),
	}, pubkey, signedPublication(t, secret, pubkey))
	if err == nil || err.Error() != errQuota {
		t.Fatalf("last-resort package bypassed total quota: %v", err)
	}
	records, err := a.coordinator.ListKeyPackagesForIdentity(pubkey)
	if err != nil || len(records) != 2 {
		t.Fatalf("quota rejection changed retained packages: %d %v", len(records), err)
	}
}

func TestListBoundedSearchAndContinuation(t *testing.T) {
	config := disabledAbuse()
	config.KeyPackageQuota = KeyPackageQuotaConfig{MaxPerIdentity: 10}
	a, pubkey := testAdapter(t, config)
	secret := nostr.GeneratePrivateKey()
	pubkey, _ = nostr.GetPublicKey(secret)
	for i := 1; i <= 3; i++ {
		publishFixture(t, a, secret, pubkey, fmt.Sprintf("kp-%d", i), "regular_alice")
	}
	limit := 1
	search, err := nip19.EncodePublicKey(pubkey)
	if err != nil {
		t.Fatal(err)
	}
	first, err := a.ListKeyPackages(ListKeyPackagesInput{Search: []string{search}, Limit: &limit}, "caller")
	if err != nil || len(first.KeyPackages) != 1 || first.KeyPackages[0].Ref != "kp-3" || first.Next == nil {
		t.Fatalf("first page: %+v %v", first, err)
	}
	if len(first.Next.Search) != 1 || first.Next.Search[0] != pubkey {
		t.Fatalf("continuation search was not canonicalized: %+v", first.Next)
	}
	publishFixture(t, a, secret, pubkey, "kp-after-snapshot", "regular_alice")
	second, err := a.ListKeyPackages(ListKeyPackagesInput{
		Search: first.Next.Search, Cursor: &first.Next.Cursor, Limit: &first.Next.Limit,
	}, "caller")
	if err != nil || len(second.KeyPackages) != 1 || second.KeyPackages[0].Ref != "kp-2" || second.Next == nil {
		t.Fatalf("second page: %+v %v", second, err)
	}
	third, err := a.ListKeyPackages(ListKeyPackagesInput{
		Search: second.Next.Search, Cursor: &second.Next.Cursor, Limit: &second.Next.Limit,
	}, "caller")
	if err != nil || len(third.KeyPackages) != 1 || third.KeyPackages[0].Ref != "kp-1" || third.Next != nil {
		t.Fatalf("third page: %+v %v", third, err)
	}
}

func TestKeyPackagePagesCrossStorageBatchesWithoutGaps(t *testing.T) {
	config := disabledAbuse()
	config.KeyPackageQuota = KeyPackageQuotaConfig{MaxPerIdentity: 100}
	a, _ := testAdapter(t, config)
	secret := nostr.GeneratePrivateKey()
	pubkey, _ := nostr.GetPublicKey(secret)
	for i := 0; i < 40; i++ {
		publishFixture(t, a, secret, pubkey, fmt.Sprintf("kp-%02d", i), "regular_alice")
	}
	limit := 10
	var cursor *string
	got := make([]string, 0, 40)
	for {
		page, err := a.ListKeyPackages(ListKeyPackagesInput{Cursor: cursor, Limit: &limit}, "reader")
		if err != nil {
			t.Fatal(err)
		}
		for _, record := range page.KeyPackages {
			got = append(got, record.Ref)
		}
		if page.Next == nil {
			break
		}
		cursor = stringPtr(page.Next.Cursor)
	}
	for i := range 40 {
		want := fmt.Sprintf("kp-%02d", 39-i)
		if got[i] != want {
			t.Fatalf("descending page %d: got %q, want %q", i, got[i], want)
		}
	}
}

func TestWelcomePagePinsHighWaterSnapshot(t *testing.T) {
	a, _ := testAdapter(t, disabledAbuse())
	for i := byte(1); i <= 3; i++ {
		if _, err := a.StoreWelcome(StoreWelcomeInput{
			Target: "target", Ref: "kp", B64: base64.StdEncoding.EncodeToString([]byte{i}),
		}, "caller"); err != nil {
			t.Fatal(err)
		}
	}
	limit := 2
	first, err := a.FetchWelcomes(FetchWelcomesInput{Limit: &limit}, "target")
	if err != nil || len(first.Welcomes) != 2 || first.Next == nil {
		t.Fatalf("first welcome page: %+v %v", first, err)
	}
	if _, err := a.StoreWelcome(StoreWelcomeInput{
		Target: "target", Ref: "kp", B64: base64.StdEncoding.EncodeToString([]byte{4}),
	}, "caller"); err != nil {
		t.Fatal(err)
	}
	next, err := a.FetchWelcomes(FetchWelcomesInput{
		Cursor: &first.Next.Cursor, Limit: &first.Next.Limit,
	}, "target")
	if err != nil || len(next.Welcomes) != 1 || next.Welcomes[0].B64 != base64.StdEncoding.EncodeToString([]byte{3}) || next.Next != nil {
		t.Fatalf("snapshot continuation: %+v %v", next, err)
	}
}

func TestRemoveKeyPackageRequiresOwner(t *testing.T) {
	config := disabledAbuse()
	a, _ := testAdapter(t, config)
	secret := nostr.GeneratePrivateKey()
	pubkey, _ := nostr.GetPublicKey(secret)
	publishFixture(t, a, secret, pubkey, "owned", "regular_alice")
	if _, err := a.RemoveKeyPackages(RemoveKeyPackagesInput{Refs: []string{"owned"}}, "other"); err == nil ||
		!strings.Contains(err.Error(), "Unauthorized key package ref") {
		t.Fatalf("non-owner removed package: %v", err)
	}
	removed, err := a.RemoveKeyPackages(RemoveKeyPackagesInput{Refs: []string{"owned"}}, pubkey)
	if err != nil || len(removed.Refs) != 1 || removed.Refs[0] != "owned" {
		t.Fatalf("owner removal: %+v %v", removed, err)
	}
	if _, err := a.RemoveKeyPackages(RemoveKeyPackagesInput{Refs: []string{"owned"}}, pubkey); err == nil ||
		!strings.Contains(err.Error(), "Unknown key package ref") {
		t.Fatalf("missing package error: %v", err)
	}
}

func TestWelcomeJoinAndGroupMessageTools(t *testing.T) {
	config := disabledAbuse()
	config.KeyPackageQuota = KeyPackageQuotaConfig{MaxPerIdentity: 10}
	a, pubkey := testAdapter(t, config)
	secret := nostr.GeneratePrivateKey()
	pubkey, _ = nostr.GetPublicKey(secret)
	publishFixture(t, a, secret, pubkey, "kp-1", "regular_alice")

	after := int64(5)
	welcome := StoreWelcomeInput{Target: "target", Ref: "kp-1", B64: base64.StdEncoding.EncodeToString([]byte{0, 255}), After: &after}
	stored, err := a.StoreWelcome(welcome, "ephemeral")
	if err != nil {
		t.Fatal(err)
	}
	if retry, err := a.StoreWelcome(welcome, "ephemeral"); err != nil || retry.At != stored.At {
		t.Fatalf("welcome retry: %+v %v", retry, err)
	}
	inbox, err := a.FetchWelcomes(FetchWelcomesInput{}, "target")
	if err != nil || len(inbox.Welcomes) != 1 || inbox.Welcomes[0].B64 != welcome.B64 || inbox.Welcomes[0].After == nil || *inbox.Welcomes[0].After != after {
		t.Fatalf("welcome fetch: %+v %v", inbox, err)
	}
	if _, err := a.FetchWelcomes(FetchWelcomesInput{}, "other"); err != nil {
		t.Fatal(err)
	}
	inbox, err = a.FetchWelcomes(FetchWelcomesInput{Consumed: []WelcomeRef{{Ref: "kp-1", At: stored.At}}}, "target")
	if err != nil || len(inbox.Welcomes) != 0 {
		t.Fatalf("welcome ack: %+v %v", inbox, err)
	}

	if _, err := a.StoreJoinRequest(StoreJoinRequestInput{GroupID: "g1", Ref: "kp-1"}, "not-owner"); err == nil || !strings.Contains(err.Error(), "Unauthorized key package ref") {
		t.Fatalf("join request owner binding: %v", err)
	}
	join, err := a.StoreJoinRequest(StoreJoinRequestInput{GroupID: "g1", Ref: "kp-1"}, pubkey)
	if err != nil {
		t.Fatal(err)
	}
	join2, err := a.StoreJoinRequest(StoreJoinRequestInput{GroupID: "g2", Ref: "kp-1"}, pubkey)
	if err != nil {
		t.Fatal(err)
	}
	joins, err := a.FetchJoinRequests(FetchJoinRequestsInput{Groups: []JoinRequestGroupInput{{GroupID: "g1"}, {GroupID: "g2"}}}, "admin")
	if err != nil || len(joins.Requests) != 2 || joins.Requests[0].GroupID != "g1" || joins.Requests[1].GroupID != "g2" {
		t.Fatalf("join requests: %+v %v", joins, err)
	}
	joins, err = a.FetchJoinRequests(FetchJoinRequestsInput{
		Groups: []JoinRequestGroupInput{{GroupID: "g1"}, {GroupID: "g2"}},
		Consumed: []JoinRequestGroupRef{
			{GroupID: "g1", Pubkey: pubkey, At: join.At},
			{GroupID: "g2", Pubkey: pubkey, At: join2.At},
		},
	}, "admin")
	if err != nil || len(joins.Requests) != 0 {
		t.Fatalf("join acknowledgements: %+v %v", joins, err)
	}

	for i := 0; i < 3; i++ {
		out, err := a.PostMessage(PostMessageInput{GroupID: "g1", B64: base64.StdEncoding.EncodeToString([]byte{byte(i)})}, "caller")
		if err != nil || out.Cursor != int64(i+1) {
			t.Fatalf("post %d: %+v %v", i, out, err)
		}
	}
	if other, err := a.PostMessage(PostMessageInput{GroupID: "g2", B64: base64.StdEncoding.EncodeToString([]byte{9})}, "caller"); err != nil || other.Cursor != 1 {
		t.Fatalf("per-group cursor: %+v %v", other, err)
	}
	limit := 2
	page, err := a.FetchMessages(FetchMessagesInput{Groups: []GroupInput{{GroupID: "g1"}, {GroupID: "g2"}}, Limit: &limit}, "reader")
	if err != nil || len(page.Messages) != 2 || page.Next == nil || len(page.Next.Groups) != 2 {
		t.Fatalf("bounded messages: %+v %v", page, err)
	}
	next, err := a.FetchMessages(*page.Next, "reader")
	if err != nil || len(next.Messages) != 2 || next.Next != nil {
		t.Fatalf("message continuation: %+v %v", next, err)
	}
}

func TestWelcomeRetryIsIdempotentAndDistinctRecordGetsUniqueTimestamp(t *testing.T) {
	a, _ := testAdapter(t, disabledAbuse())
	input := StoreWelcomeInput{
		Target: "target", Ref: "kp", B64: base64.StdEncoding.EncodeToString([]byte("welcome")),
	}
	first, err := a.StoreWelcome(input, "sender")
	if err != nil {
		t.Fatal(err)
	}
	retry, err := a.StoreWelcome(input, "sender")
	if err != nil || retry.At != first.At {
		t.Fatalf("welcome retry changed timestamp: first=%+v retry=%+v err=%v", first, retry, err)
	}
	input.B64 = base64.StdEncoding.EncodeToString([]byte("different"))
	distinct, err := a.StoreWelcome(input, "sender")
	if err != nil || distinct.At <= first.At {
		t.Fatalf("distinct welcome timestamp is not unique: first=%+v distinct=%+v err=%v", first, distinct, err)
	}
}

func TestJoinRequestRefreshesExistingGroupRequester(t *testing.T) {
	config := disabledAbuse()
	a, _ := testAdapter(t, config)
	secret := nostr.GeneratePrivateKey()
	owner, _ := nostr.GetPublicKey(secret)
	publishFixture(t, a, secret, owner, "kp-old", "regular_alice")
	publishFixture(t, a, secret, owner, "kp-new", "regular_alice")

	first, err := a.StoreJoinRequest(StoreJoinRequestInput{GroupID: "group", Ref: "kp-old"}, owner)
	if err != nil {
		t.Fatal(err)
	}
	refreshed, err := a.StoreJoinRequest(StoreJoinRequestInput{GroupID: "group", Ref: "kp-new"}, owner)
	if err != nil || refreshed.At < first.At {
		t.Fatalf("join-request refresh: first=%+v refreshed=%+v err=%v", first, refreshed, err)
	}
	requests, err := a.FetchJoinRequests(FetchJoinRequestsInput{
		Groups: []JoinRequestGroupInput{{GroupID: "group"}},
	}, "admin")
	if err != nil || len(requests.Requests) != 1 || requests.Requests[0].Ref != "kp-new" {
		t.Fatalf("refresh did not update the existing row: %+v %v", requests, err)
	}
}

func TestJoinRequestPageAcknowledgesOnlyFirstPage(t *testing.T) {
	config := disabledAbuse()
	config.KeyPackageQuota = KeyPackageQuotaConfig{MaxPerIdentity: 10}
	a, _ := testAdapter(t, config)
	users := make([]struct {
		pubkey string
		secret string
	}, 2)
	for i := range users {
		users[i].secret = nostr.GeneratePrivateKey()
		users[i].pubkey, _ = nostr.GetPublicKey(users[i].secret)
	}
	for index, user := range users {
		publishFixture(t, a, user.secret, user.pubkey, fmt.Sprintf("kp-%d", index), "regular_alice")
		for _, group := range []string{"ga", "gb"} {
			if _, err := a.StoreJoinRequest(StoreJoinRequestInput{
				GroupID: group, Ref: fmt.Sprintf("kp-%d", index),
			}, user.pubkey); err != nil {
				t.Fatal(err)
			}
		}
	}
	pending, err := a.FetchJoinRequests(FetchJoinRequestsInput{
		Groups: []JoinRequestGroupInput{{GroupID: "ga"}},
	}, "admin")
	if err != nil || len(pending.Requests) != 2 {
		t.Fatalf("seeded requests: %+v %v", pending, err)
	}
	var ackAt int64
	for _, request := range pending.Requests {
		if request.Pubkey == users[0].pubkey {
			ackAt = request.At
		}
	}
	if ackAt == 0 {
		t.Fatal("couldn't find acknowledgement record")
	}
	limit := 2
	first, err := a.FetchJoinRequests(FetchJoinRequestsInput{
		Groups:   []JoinRequestGroupInput{{GroupID: "ga"}, {GroupID: "gb"}},
		Consumed: []JoinRequestGroupRef{{GroupID: "ga", Pubkey: users[0].pubkey, At: ackAt}},
		Limit:    &limit,
	}, "admin")
	if err != nil || len(first.Requests) != 2 || first.Next == nil || len(first.Next.Groups) != 1 || first.Next.Groups[0].GroupID != "gb" {
		t.Fatalf("first join page: %+v %v", first, err)
	}
	second, err := a.FetchJoinRequests(FetchJoinRequestsInput{
		Groups: first.Next.Groups, Limit: &first.Next.Limit,
	}, "admin")
	if err != nil || len(second.Requests) != 1 || second.Requests[0].Pubkey != users[1].pubkey || second.Next != nil {
		t.Fatalf("continuation: %+v %v", second, err)
	}
}

func TestMessagePagePinsUnreachedGroupSnapshot(t *testing.T) {
	a, _ := testAdapter(t, disabledAbuse())
	encode := func(value byte) string { return base64.StdEncoding.EncodeToString([]byte{value}) }
	if _, err := a.PostMessage(PostMessageInput{GroupID: "ga", B64: encode(1)}, "caller"); err != nil {
		t.Fatal(err)
	}
	for i := byte(1); i <= 2; i++ {
		if _, err := a.PostMessage(PostMessageInput{GroupID: "gb", B64: encode(i)}, "caller"); err != nil {
			t.Fatal(err)
		}
	}
	limit := 1
	first, err := a.FetchMessages(FetchMessagesInput{
		Groups: []GroupInput{{GroupID: "ga"}, {GroupID: "gb"}}, Limit: &limit,
	}, "reader")
	if err != nil || len(first.Messages) != 1 || first.Next == nil || len(first.Next.Groups) != 1 ||
		first.Next.Groups[0].GroupID != "gb" || first.Next.Groups[0].Before == nil {
		t.Fatalf("first page: %+v %v", first, err)
	}
	if _, err := a.PostMessage(PostMessageInput{GroupID: "gb", B64: encode(3)}, "caller"); err != nil {
		t.Fatal(err)
	}
	nextInput := *first.Next
	more := 10
	nextInput.Limit = &more
	second, err := a.FetchMessages(nextInput, "reader")
	if err != nil || len(second.Messages) != 2 || second.Next != nil {
		t.Fatalf("snapshot continuation: %+v %v", second, err)
	}
	for _, message := range second.Messages {
		if message.Cursor > 2 {
			t.Fatalf("post after snapshot was returned: %+v", message)
		}
	}
}

func TestPageByteCapDoesNotSkipLargeFirstRecord(t *testing.T) {
	a, _ := testAdapter(t, disabledAbuse())
	small := base64.StdEncoding.EncodeToString([]byte{1})
	large := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 300<<10))
	if _, err := a.PostMessage(PostMessageInput{GroupID: "small", B64: small}, "caller"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.PostMessage(PostMessageInput{GroupID: "large", B64: large}, "caller"); err != nil {
		t.Fatal(err)
	}
	limit := 10
	first, err := a.FetchMessages(FetchMessagesInput{
		Groups: []GroupInput{{GroupID: "small"}, {GroupID: "large"}}, Limit: &limit,
	}, "reader")
	if err != nil || len(first.Messages) != 1 || first.Next == nil {
		t.Fatalf("first page: %d messages, next=%+v err=%v", len(first.Messages), first.Next, err)
	}
	second, err := a.FetchMessages(*first.Next, "reader")
	if err != nil || len(second.Messages) != 1 || second.Messages[0].GroupID != "large" || second.Messages[0].B64 != large || second.Next != nil {
		t.Fatalf("large record continuation: %+v %v", second, err)
	}
}

func TestAdapterValidationAndBudgets(t *testing.T) {
	config := disabledAbuse()
	config.RateLimit = RateLimitConfig{Enabled: true, Burst: 1, RefillPerMinute: 0}
	config.InboundByteRate = RateLimitConfig{Enabled: true, Burst: 3, RefillPerMinute: 0}
	a, _ := testAdapter(t, config)
	if _, err := a.ListKeyPackages(ListKeyPackagesInput{}, "client"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ListKeyPackages(ListKeyPackagesInput{}, "client"); err == nil || err.Error() != errRateLimit {
		t.Fatalf("request rate limit: %v", err)
	}
	if _, err := a.PostMessage(PostMessageInput{GroupID: "g", B64: base64.StdEncoding.EncodeToString([]byte{1, 2, 3})}, "other"); err == nil || err.Error() != errByteLimit {
		t.Fatalf("inbound byte budget: %v", err)
	}
	if _, err := a.PostMessage(PostMessageInput{GroupID: "g", B64: "%%%"}, "third"); err == nil || !strings.Contains(err.Error(), errInvalidMessage) {
		t.Fatalf("invalid base64: %v", err)
	}
	if _, err := a.FetchMessages(FetchMessagesInput{Groups: []GroupInput{{GroupID: "g"}, {GroupID: "g"}}}, "reader"); err == nil {
		t.Fatal("duplicate group IDs accepted")
	}
	for _, after := range []int64{0, -1} {
		if _, err := a.FetchMessages(FetchMessagesInput{
			Groups: []GroupInput{{GroupID: "g", After: &after}},
		}, "reader"); err == nil {
			t.Fatalf("non-positive after cursor %d accepted", after)
		}
	}
	if _, err := a.FetchJoinRequests(FetchJoinRequestsInput{
		Groups: []JoinRequestGroupInput{{GroupID: "requested"}},
		Consumed: []JoinRequestGroupRef{{
			GroupID: "unrequested", Pubkey: "requester", At: 1,
		}},
	}, "reader"); err == nil {
		t.Fatal("join-request acknowledgment for an unrequested group accepted")
	}
	if _, err := a.FetchWelcomes(FetchWelcomesInput{Cursor: stringPtr("bad")}, "reader"); err == nil {
		t.Fatal("malformed pagination cursor accepted")
	}
}

func TestDecodedPayloadLimitsAreExact(t *testing.T) {
	a, _ := testAdapter(t, disabledAbuse())
	atLimit := bytes.Repeat([]byte{7}, maxMLSBytes)
	overLimit := bytes.Repeat([]byte{7}, maxMLSBytes+1)
	if _, err := a.PostMessage(PostMessageInput{
		GroupID: "max", B64: base64.StdEncoding.EncodeToString(atLimit),
	}, "caller"); err != nil {
		t.Fatalf("payload at limit rejected: %v", err)
	}
	if _, err := a.PostMessage(PostMessageInput{
		GroupID: "max", B64: base64.StdEncoding.EncodeToString(overLimit),
	}, "caller"); err == nil || err.Error() != errInvalidMessage {
		t.Fatalf("oversized message payload: %v", err)
	}
	if _, err := a.StoreWelcome(StoreWelcomeInput{
		Target: "target", Ref: "kp", B64: base64.StdEncoding.EncodeToString(overLimit),
	}, "caller"); err == nil || err.Error() != errInvalidWelcome {
		t.Fatalf("oversized welcome payload: %v", err)
	}
	secret := nostr.GeneratePrivateKey()
	pubkey, _ := nostr.GetPublicKey(secret)
	event := signedPublication(t, secret, pubkey)
	if _, err := a.PublishKeyPackage(PublishKeyPackageInput{
		Ref: "oversized", B64: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, maxKeyPackageBytes+1)),
	}, pubkey, event); err == nil || err.Error() != errInvalidPackage {
		t.Fatalf("oversized key package: %v", err)
	}
}

type adapterTestSink struct {
	active       atomic.Bool
	started      chan struct{}
	startOnce    sync.Once
	mu           sync.Mutex
	frames       []string
	stopAfter    int
	stopOnRecord bool
}

func newAdapterTestSink(stopAfter int, stopOnRecord bool) *adapterTestSink {
	return &adapterTestSink{
		started: make(chan struct{}), stopAfter: stopAfter, stopOnRecord: stopOnRecord,
	}
}

func (s *adapterTestSink) Start(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	s.active.Store(true)
	s.startOnce.Do(func() { close(s.started) })
	return true
}

func (s *adapterTestSink) Write(ctx context.Context, frame string) bool {
	if ctx.Err() != nil || !s.active.Load() {
		return false
	}
	s.mu.Lock()
	s.frames = append(s.frames, frame)
	count := len(s.frames)
	s.mu.Unlock()
	if (s.stopAfter > 0 && count >= s.stopAfter) ||
		(s.stopOnRecord && strings.HasSuffix(frame, "\n")) {
		s.active.Store(false)
	}
	return true
}

func (s *adapterTestSink) IsActive() bool { return s.active.Load() }

func (s *adapterTestSink) Close(context.Context) { s.active.Store(false) }

func (s *adapterTestSink) snapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.frames...)
}

func TestSubscribeMessagesStreamsBacklogBeforeLive(t *testing.T) {
	a, _ := testAdapter(t, disabledAbuse())
	post := func(group, payload string) {
		t.Helper()
		_, err := a.PostMessage(PostMessageInput{
			GroupID: group, B64: base64.StdEncoding.EncodeToString([]byte(payload)),
		}, "publisher")
		if err != nil {
			t.Fatal(err)
		}
	}
	post("stream-group", "backlog")

	sink := newAdapterTestSink(2, false)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resultCh := make(chan struct {
		out SubscribeMessagesOutput
		err error
	}, 1)
	go func() {
		out, err := a.SubscribeMessages(ctx, SubscribeMessagesInput{
			Groups: []GroupInput{{GroupID: "stream-group"}},
		}, "reader", sink)
		resultCh <- struct {
			out SubscribeMessagesOutput
			err error
		}{out: out, err: err}
	}()
	<-sink.started
	post("stream-group", "live")
	select {
	case result := <-resultCh:
		if result.err != nil || !result.out.Subscribed {
			t.Fatalf("subscribe result: %+v %v", result.out, result.err)
		}
	case <-ctx.Done():
		t.Fatal("subscription did not stop after the sink became inactive")
	}

	frames := sink.snapshot()
	if len(frames) != 2 {
		t.Fatalf("expected backlog and live frames, got %d: %q", len(frames), frames)
	}
	for i, want := range []string{"backlog", "live"} {
		var got GroupMessage
		if err := json.Unmarshal([]byte(strings.TrimSuffix(frames[i], "\n")), &got); err != nil {
			t.Fatal(err)
		}
		if got.Cursor != int64(i+1) || got.B64 != base64.StdEncoding.EncodeToString([]byte(want)) {
			t.Fatalf("frame %d: %+v", i, got)
		}
	}
}

func TestSubscribeMessagesMergesBacklogsAndFragmentsLargeRecords(t *testing.T) {
	a, _ := testAdapter(t, disabledAbuse())
	for _, item := range []struct{ group, value string }{{"group-a", "a1"}, {"group-b", "b1"}} {
		if _, err := a.PostMessage(PostMessageInput{
			GroupID: item.group, B64: base64.StdEncoding.EncodeToString([]byte(item.value)),
		}, "publisher"); err != nil {
			t.Fatal(err)
		}
	}
	merged := newAdapterTestSink(2, false)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := a.SubscribeMessages(ctx, SubscribeMessagesInput{
		Groups: []GroupInput{{GroupID: "group-a"}, {GroupID: "group-b"}},
	}, "reader", merged)
	if err != nil || !out.Subscribed {
		t.Fatalf("merged subscription: %+v %v", out, err)
	}
	frames := merged.snapshot()
	if len(frames) != 2 {
		t.Fatalf("merged backlog frame count=%d", len(frames))
	}
	for i, want := range []string{"group-a", "group-b"} {
		var got GroupMessage
		if err := json.Unmarshal([]byte(strings.TrimSuffix(frames[i], "\n")), &got); err != nil {
			t.Fatal(err)
		}
		if got.GroupID != want {
			t.Fatalf("merged frame %d group=%q, want %q", i, got.GroupID, want)
		}
	}

	payload := bytes.Repeat([]byte{7}, 100_000)
	encoded := base64.StdEncoding.EncodeToString(payload)
	if _, err := a.PostMessage(PostMessageInput{GroupID: "large", B64: encoded}, "publisher"); err != nil {
		t.Fatal(err)
	}
	large := newAdapterTestSink(0, true)
	out, err = a.SubscribeMessages(ctx, SubscribeMessagesInput{
		Groups: []GroupInput{{GroupID: "large"}},
	}, "reader", large)
	if err != nil || !out.Subscribed {
		t.Fatalf("large subscription: %+v %v", out, err)
	}
	writes := large.snapshot()
	if len(writes) != 1 {
		t.Fatalf("expected one write for the complete oversized record, got %d", len(writes))
	}
	wire := writes[0]
	if !strings.HasSuffix(wire, "\n") {
		t.Fatal("oversized record lost newline framing")
	}
	var got GroupMessage
	if err := json.Unmarshal([]byte(strings.TrimSuffix(wire, "\n")), &got); err != nil {
		t.Fatal(err)
	}
	if got.GroupID != "large" || got.B64 != encoded {
		t.Fatal("oversized message payload changed")
	}
}

func TestWireContractsOmitOptionalContinuation(t *testing.T) {
	raw, err := json.Marshal(FetchMessagesOutput{Messages: []GroupMessage{}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"next"`) {
		t.Fatalf("nil continuation must be omitted: %s", raw)
	}
	if _, err := json.Marshal(ConsumeKeyPackageOutput{}); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(cordn.ErrTooManyJoinRequests, storage.ErrTooManyJoinRequests) {
		t.Fatal("shared join-request cap error changed")
	}
}
