package server

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	cordn "github.com/bitkarrot/cordn-go"
	"github.com/bitkarrot/cordn-go/internal/mls"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
)

const (
	maxPageLimit             = 500
	maxGroupsPerRequest      = 500
	maxAcksPerRequest        = 500
	maxRemovalRefsPerRequest = 500
	maxSearchKeysPerRequest  = 500
	maxIdentifierChars       = 256
	maxMLSBytes              = 1 << 20
	maxKeyPackageBytes       = 64 << 10
	maxPageBytes             = 256 << 10
	storageBatchSize         = 32
)

const (
	errRateLimit        = "Rate limit exceeded"
	errByteLimit        = "Inbound byte budget exceeded"
	errQuota            = "Key package quota exceeded"
	errMissingEvent     = "Missing publication event"
	errSignerMismatch   = "Publication event signer does not match injected client pubkey"
	errIdentityMismatch = "Key package credential identity does not match publication event signer"
	errInvalidPackage   = "Invalid kp_64"
	errInvalidWelcome   = "Invalid welcome_64"
	errInvalidMessage   = "Invalid msg_64"
	errTooFarBehind     = "Subscription fell too far behind; reconnect from your last cursor"
)

type AdapterError struct {
	Kind    string
	Message string
}

func (e *AdapterError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return e.Kind
}

func adapterError(kind, message string) error {
	return &AdapterError{Kind: kind, Message: message}
}

type Adapter struct {
	coordinator *cordn.Coordinator
	abuse       AbuseProtectionConfig
	now         func() int64
	requests    *tokenBuckets
	inbound     *tokenBuckets

	publishMu sync.Mutex
	stop      chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func NewAdapter(coordinator *cordn.Coordinator, abuse AbuseProtectionConfig, now func() int64) *Adapter {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	a := &Adapter{
		coordinator: coordinator, abuse: abuse, now: now,
		requests: newTokenBuckets(abuse.RateLimit),
		inbound:  newTokenBuckets(abuse.InboundByteRate),
		stop:     make(chan struct{}), done: make(chan struct{}),
	}
	if abuse.RateLimit.Enabled && abuse.RateLimit.IdleTTLMillis > 0 {
		go a.sweepBuckets()
	} else {
		close(a.done)
	}
	return a
}

func (a *Adapter) Close() {
	a.closeOnce.Do(func() {
		close(a.stop)
		<-a.done
	})
}

func (a *Adapter) sweepBuckets() {
	defer close(a.done)
	ticker := time.NewTicker(sweepInterval(a.abuse.RateLimit.IdleTTLMillis))
	defer ticker.Stop()
	for {
		select {
		case <-a.stop:
			return
		case <-ticker.C:
			a.requests.sweep(a.now())
		}
	}
}

func (a *Adapter) checkRequest(caller, _ string) error {
	if !a.requests.check(caller, a.now()) {
		return adapterError(errRateLimit, errRateLimit)
	}
	return nil
}

func (a *Adapter) chargeInbound(_ string, bytes int) error {
	if !a.inbound.checkCost("inbound-bytes", a.now(), float64(bytes)) {
		return adapterError(errByteLimit, errByteLimit)
	}
	return nil
}

func (a *Adapter) PublishKeyPackage(input PublishKeyPackageInput, caller string, event *nostr.Event) (PublishKeyPackageOutput, error) {
	if err := a.checkRequest(caller, "publishKeyPackage"); err != nil {
		return PublishKeyPackageOutput{}, err
	}
	if err := requireIdentifier(input.Ref, "kp_ref"); err != nil {
		return PublishKeyPackageOutput{}, err
	}
	if err := requireNonEmpty(input.B64, "kp_64"); err != nil {
		return PublishKeyPackageOutput{}, err
	}
	if err := requireBase64Length(input.B64, maxKeyPackageBytes, "kp_64"); err != nil {
		return PublishKeyPackageOutput{}, err
	}
	if err := a.chargeInbound("kp_publish", len(input.B64)); err != nil {
		return PublishKeyPackageOutput{}, err
	}
	raw, err := decodeBase64(input.B64)
	if err != nil || len(raw) > maxKeyPackageBytes {
		return PublishKeyPackageOutput{}, adapterError(errInvalidPackage, errInvalidPackage)
	}
	identity, lastResort, err := mls.Inspect(raw)
	if err != nil {
		return PublishKeyPackageOutput{}, adapterError(errInvalidPackage, errInvalidPackage)
	}
	if event == nil {
		return PublishKeyPackageOutput{}, adapterError(errMissingEvent, errMissingEvent)
	}
	if !event.CheckID() {
		return PublishKeyPackageOutput{}, adapterError("Invalid publication event", "Invalid publication event")
	}
	valid, err := event.CheckSignature()
	if err != nil || !valid {
		return PublishKeyPackageOutput{}, adapterError("Invalid publication event", "Invalid publication event")
	}
	if event.Kind != contextVMRPC {
		return PublishKeyPackageOutput{}, adapterError("Invalid publication event", "Invalid publication event")
	}
	if event.PubKey != caller {
		return PublishKeyPackageOutput{}, adapterError(errSignerMismatch, errSignerMismatch)
	}
	if identity != event.PubKey {
		return PublishKeyPackageOutput{}, adapterError(errIdentityMismatch, errIdentityMismatch)
	}

	// Quota planning and insertion are one adapter-level critical section.
	a.publishMu.Lock()
	defer a.publishMu.Unlock()
	if existing, err := a.coordinator.GetKeyPackage(input.Ref); err != nil {
		return PublishKeyPackageOutput{}, err
	} else if existing != nil {
		msg := fmt.Sprintf("Key package ref already published: %s", input.Ref)
		return PublishKeyPackageOutput{}, adapterError("Invalid input", msg)
	}
	evictions, err := a.planKeyPackageEviction(identity, lastResort)
	if err != nil {
		return PublishKeyPackageOutput{}, err
	}
	eventJSON, err := marshalNostrEvent(event)
	if err != nil {
		return PublishKeyPackageOutput{}, err
	}
	record, err := a.coordinator.PublishKeyPackage(identity, input.Ref, raw, lastResort, eventJSON)
	if err != nil {
		return PublishKeyPackageOutput{}, err
	}
	for _, ref := range evictions {
		if _, err := a.coordinator.RemoveKeyPackage(ref); err != nil {
			return PublishKeyPackageOutput{}, err
		}
	}
	return PublishKeyPackageOutput{Ref: record.Ref, LastResort: record.LastResort, At: record.PublishedAt}, nil
}

func (a *Adapter) ConsumeKeyPackage(input ConsumeKeyPackageInput, caller string) (ConsumeKeyPackageOutput, error) {
	if err := a.checkRequest(caller, "consumeKeyPackage"); err != nil {
		return ConsumeKeyPackageOutput{}, err
	}
	if err := requireIdentifier(input.ID, "id"); err != nil {
		return ConsumeKeyPackageOutput{}, err
	}
	record, err := a.coordinator.ConsumeKeyPackage(input.ID)
	if err != nil || record == nil {
		return ConsumeKeyPackageOutput{}, err
	}
	var event NostrEvent
	if err := json.Unmarshal(record.PublicationEvent, &event); err != nil || !validStoredEvent(event) {
		return ConsumeKeyPackageOutput{}, adapterError("Invalid input", "corrupt publication event")
	}
	return ConsumeKeyPackageOutput{KeyPackage: &ConsumedKeyPackage{
		Pubkey: record.StablePubkey, Ref: record.Ref, LastResort: record.LastResort,
		At: record.PublishedAt, Event: event,
	}}, nil
}

func (a *Adapter) ListKeyPackages(input ListKeyPackagesInput, caller string) (ListKeyPackagesOutput, error) {
	if err := a.checkRequest(caller, "listAvailableKeyPackages"); err != nil {
		return ListKeyPackagesOutput{}, err
	}
	if err := validatePage(input.Limit, input.Cursor != nil); err != nil {
		return ListKeyPackagesOutput{}, err
	}
	var identities []string
	if input.Search != nil {
		var err error
		identities, err = normalizeSearch(input.Search)
		if err != nil {
			return ListKeyPackagesOutput{}, err
		}
	}
	if input.Limit == nil {
		records, err := a.coordinator.ListKeyPackages(identities)
		if err != nil {
			return ListKeyPackagesOutput{}, err
		}
		items := make([]AvailableKeyPackage, 0, len(records))
		for _, record := range records {
			items = append(items, mapKeyPackage(record))
		}
		return ListKeyPackagesOutput{KeyPackages: items}, nil
	}
	limit := *input.Limit
	last, err := a.coordinator.SnapshotKeyPackageSequence()
	if err != nil {
		return ListKeyPackagesOutput{}, err
	}
	if last == math.MaxInt64 {
		return ListKeyPackagesOutput{}, adapterError("Invalid input", "Invalid pagination cursor")
	}
	cursor, err := decodeCursor(input.Cursor, last+1)
	if err != nil {
		return ListKeyPackagesOutput{}, err
	}
	page, err := collectPage(limit, 0, cursor.before, func(before int64, size int) ([]cordn.KeyPackageMetadata, error) {
		return a.coordinator.ListKeyPackagesPage(cursor.after, before, identities, size, true)
	}, func(r cordn.KeyPackageMetadata) int64 { return r.Sequence }, mapKeyPackage)
	if err != nil {
		return ListKeyPackagesOutput{}, err
	}
	out := ListKeyPackagesOutput{KeyPackages: page.items}
	if page.hasMore && page.last != nil {
		out.Next = &ListKeyPackagesNext{
			Search: cloneStrings(identities), Cursor: encodeCursor(0, *page.last), Limit: limit,
		}
	}
	return out, nil
}

func (a *Adapter) RemoveKeyPackages(input RemoveKeyPackagesInput, caller string) (RemoveKeyPackagesOutput, error) {
	if err := a.checkRequest(caller, "removeKeyPackages"); err != nil {
		return RemoveKeyPackagesOutput{}, err
	}
	if len(input.Refs) == 0 || len(input.Refs) > maxRemovalRefsPerRequest {
		return RemoveKeyPackagesOutput{}, adapterError("Invalid input", fmt.Sprintf("kp_refs must contain 1-%d refs", maxRemovalRefsPerRequest))
	}
	removed := make([]string, 0, len(input.Refs))
	for _, ref := range input.Refs {
		if err := requireIdentifier(ref, "kp_refs"); err != nil {
			return RemoveKeyPackagesOutput{}, err
		}
		record, err := a.coordinator.GetKeyPackage(ref)
		if err != nil {
			return RemoveKeyPackagesOutput{}, err
		}
		if record == nil {
			return RemoveKeyPackagesOutput{}, adapterError("Unknown key package ref", "Unknown key package ref: "+ref)
		}
		if record.StablePubkey != caller {
			return RemoveKeyPackagesOutput{}, adapterError("Unauthorized key package ref", "Unauthorized key package ref: "+ref)
		}
		gone, err := a.coordinator.RemoveKeyPackage(ref)
		if err != nil {
			return RemoveKeyPackagesOutput{}, err
		}
		if gone != nil {
			removed = append(removed, gone.Ref)
		} else {
			removed = append(removed, ref)
		}
	}
	return RemoveKeyPackagesOutput{Refs: removed}, nil
}

func (a *Adapter) StoreWelcome(input StoreWelcomeInput, caller string) (StoreWelcomeOutput, error) {
	if err := a.checkRequest(caller, "storeWelcome"); err != nil {
		return StoreWelcomeOutput{}, err
	}
	if err := requireIdentifier(input.Target, "target_pk"); err != nil {
		return StoreWelcomeOutput{}, err
	}
	if err := requireIdentifier(input.Ref, "kp_ref"); err != nil {
		return StoreWelcomeOutput{}, err
	}
	if err := requireNonEmpty(input.B64, "welcome_64"); err != nil {
		return StoreWelcomeOutput{}, err
	}
	if err := requireBase64Length(input.B64, maxMLSBytes, "welcome_64"); err != nil {
		return StoreWelcomeOutput{}, err
	}
	if err := requirePositiveCursor(input.After, "after"); err != nil {
		return StoreWelcomeOutput{}, err
	}
	if err := a.chargeInbound("welcome_store", len(input.B64)); err != nil {
		return StoreWelcomeOutput{}, err
	}
	raw, err := decodeBase64(input.B64)
	if err != nil || len(raw) > maxMLSBytes {
		return StoreWelcomeOutput{}, adapterError(errInvalidWelcome, errInvalidWelcome)
	}
	record, err := a.coordinator.StoreWelcome(input.Target, input.Ref, raw, input.After)
	if err != nil {
		return StoreWelcomeOutput{}, err
	}
	return StoreWelcomeOutput{At: record.CreatedAt}, nil
}

func (a *Adapter) FetchWelcomes(input FetchWelcomesInput, caller string) (FetchWelcomesOutput, error) {
	if err := a.checkRequest(caller, "fetchPendingWelcomes"); err != nil {
		return FetchWelcomesOutput{}, err
	}
	if err := validatePage(input.Limit, input.Cursor != nil); err != nil {
		return FetchWelcomesOutput{}, err
	}
	if input.Cursor != nil && input.Consumed != nil {
		return FetchWelcomesOutput{}, adapterError("Invalid input", "consumed requires the first page")
	}
	if len(input.Consumed) > maxAcksPerRequest {
		return FetchWelcomesOutput{}, adapterError("Invalid input", "too many consumed refs")
	}
	consumed := make([]cordn.WelcomeRef, 0, len(input.Consumed))
	for _, ref := range input.Consumed {
		if err := requireIdentifier(ref.Ref, "kp_ref"); err != nil {
			return FetchWelcomesOutput{}, err
		}
		consumed = append(consumed, cordn.WelcomeRef{KeyPackageRef: ref.Ref, CreatedAt: ref.At})
	}
	if input.Limit == nil {
		records, err := a.coordinator.FetchWelcomes(caller, consumed)
		if err != nil {
			return FetchWelcomesOutput{}, err
		}
		return FetchWelcomesOutput{Welcomes: mapWelcomes(records)}, nil
	}
	if err := a.coordinator.AckWelcomes(caller, consumed); err != nil {
		return FetchWelcomesOutput{}, err
	}
	last, err := a.coordinator.SnapshotWelcomeSequence(caller)
	if err != nil {
		return FetchWelcomesOutput{}, err
	}
	if last == math.MaxInt64 {
		return FetchWelcomesOutput{}, adapterError("Invalid input", "Invalid pagination cursor")
	}
	cursor, err := decodeCursor(input.Cursor, last+1)
	if err != nil {
		return FetchWelcomesOutput{}, err
	}
	limit := *input.Limit
	page, err := collectPage(limit, 0, cursor.after, func(after int64, size int) ([]cordn.Welcome, error) {
		return a.coordinator.ListWelcomesPage(caller, after, cursor.before, size)
	}, func(r cordn.Welcome) int64 { return r.Sequence }, mapWelcome)
	if err != nil {
		return FetchWelcomesOutput{}, err
	}
	out := FetchWelcomesOutput{Welcomes: page.items}
	if page.hasMore && page.last != nil {
		out.Next = &FetchWelcomesNext{Cursor: encodeCursor(*page.last, cursor.before), Limit: limit}
	}
	return out, nil
}

func (a *Adapter) StoreJoinRequest(input StoreJoinRequestInput, caller string) (StoreJoinRequestOutput, error) {
	if err := a.checkRequest(caller, "storeJoinRequest"); err != nil {
		return StoreJoinRequestOutput{}, err
	}
	if err := requireIdentifier(input.GroupID, "gid"); err != nil {
		return StoreJoinRequestOutput{}, err
	}
	if err := requireIdentifier(input.Ref, "kp_ref"); err != nil {
		return StoreJoinRequestOutput{}, err
	}
	record, err := a.coordinator.GetKeyPackage(input.Ref)
	if err != nil {
		return StoreJoinRequestOutput{}, err
	}
	if record == nil {
		return StoreJoinRequestOutput{}, adapterError("Unknown key package ref", "Unknown key package ref: "+input.Ref)
	}
	if record.StablePubkey != caller {
		return StoreJoinRequestOutput{}, adapterError("Unauthorized key package ref", "Unauthorized key package ref: "+input.Ref)
	}
	stored, err := a.coordinator.StoreJoinRequest(input.GroupID, caller, input.Ref)
	if errors.Is(err, cordn.ErrTooManyJoinRequests) {
		return StoreJoinRequestOutput{}, adapterError("Too many pending join requests", "Too many pending join requests for this group")
	}
	if err != nil {
		return StoreJoinRequestOutput{}, err
	}
	return StoreJoinRequestOutput{At: stored.CreatedAt}, nil
}

func (a *Adapter) FetchJoinRequests(input FetchJoinRequestsInput, caller string) (FetchJoinRequestsOutput, error) {
	if err := a.checkRequest(caller, "fetchManyPendingJoinRequests"); err != nil {
		return FetchJoinRequestsOutput{}, err
	}
	groupNames := make([]string, len(input.Groups))
	for i, group := range input.Groups {
		groupNames[i] = group.GroupID
	}
	if err := validateGroups(groupNames); err != nil {
		return FetchJoinRequestsOutput{}, err
	}
	hasCursor := false
	for _, group := range input.Groups {
		hasCursor = hasCursor || group.Cursor != nil
	}
	if hasCursor && input.Limit == nil {
		return FetchJoinRequestsOutput{}, adapterError("Invalid input", "cursor requires limit")
	}
	if hasCursor && input.Consumed != nil {
		return FetchJoinRequestsOutput{}, adapterError("Invalid input", "consumed requires the first page")
	}
	if err := validatePage(input.Limit, false); err != nil {
		return FetchJoinRequestsOutput{}, err
	}
	requested := make(map[string]struct{}, len(input.Groups))
	for _, group := range input.Groups {
		if err := requireIdentifier(group.GroupID, "gid"); err != nil {
			return FetchJoinRequestsOutput{}, err
		}
		requested[group.GroupID] = struct{}{}
	}
	if len(input.Consumed) > maxAcksPerRequest {
		return FetchJoinRequestsOutput{}, adapterError("Invalid input", "too many consumed refs")
	}
	consumed := make([]cordn.JoinRequestWithGroupRef, 0, len(input.Consumed))
	for _, ack := range input.Consumed {
		if _, ok := requested[ack.GroupID]; !ok {
			return FetchJoinRequestsOutput{}, adapterError("Invalid input", "Consumed join request belongs to an unrequested group")
		}
		if err := requireIdentifier(ack.GroupID, "gid"); err != nil {
			return FetchJoinRequestsOutput{}, err
		}
		if err := requireIdentifier(ack.Pubkey, "pk"); err != nil {
			return FetchJoinRequestsOutput{}, err
		}
		consumed = append(consumed, cordn.JoinRequestWithGroupRef{
			GroupID: ack.GroupID, RequesterPubkey: ack.Pubkey, CreatedAt: ack.At,
		})
	}
	if input.Limit == nil {
		records, err := a.coordinator.FetchManyJoinRequests(groupNames, consumed)
		if err != nil {
			return FetchJoinRequestsOutput{}, err
		}
		items := make([]JoinRequest, 0, len(records))
		for _, record := range records {
			items = append(items, mapJoinRequest(record))
		}
		return FetchJoinRequestsOutput{Requests: items}, nil
	}
	for _, group := range groupNames {
		refs := make([]cordn.JoinRequestRef, 0)
		for _, ack := range consumed {
			if ack.GroupID == group {
				refs = append(refs, cordn.JoinRequestRef{RequesterPubkey: ack.RequesterPubkey, CreatedAt: ack.CreatedAt})
			}
		}
		if err := a.coordinator.AckJoinRequests(group, refs); err != nil {
			return FetchJoinRequestsOutput{}, err
		}
	}
	snapshots, err := a.coordinator.SnapshotJoinRequestSequences(groupNames)
	if err != nil {
		return FetchJoinRequestsOutput{}, err
	}
	type cursorGroup struct {
		group  string
		cursor storageCursor
	}
	cursors := make([]cursorGroup, 0, len(input.Groups))
	for _, group := range input.Groups {
		if snapshots[group.GroupID] == math.MaxInt64 {
			return FetchJoinRequestsOutput{}, adapterError("Invalid input", "Invalid pagination cursor")
		}
		cursor, err := decodeCursor(group.Cursor, snapshots[group.GroupID]+1)
		if err != nil {
			return FetchJoinRequestsOutput{}, err
		}
		cursors = append(cursors, cursorGroup{group: group.GroupID, cursor: cursor})
	}
	limit := *input.Limit
	items := make([]JoinRequest, 0, limit)
	bytes := 0
	nextGroups := make([]JoinRequestGroupInput, 0)
	stopped := false
	for _, group := range cursors {
		if stopped || len(items) >= limit {
			stopped = true
			nextGroups = append(nextGroups, JoinRequestGroupInput{
				GroupID: group.group, Cursor: stringPtr(encodeCursor(group.cursor.after, group.cursor.before)),
			})
			continue
		}
		page, err := collectPage(limit-len(items), bytes, group.cursor.after,
			func(after int64, size int) ([]cordn.JoinRequest, error) {
				return a.coordinator.ListJoinRequestsPage(group.group, after, group.cursor.before, size)
			}, func(r cordn.JoinRequest) int64 { return r.Sequence }, mapJoinRequest)
		if err != nil {
			return FetchJoinRequestsOutput{}, err
		}
		items = append(items, page.items...)
		bytes += page.bytes
		if page.hasMore {
			stopped = true
			nextGroups = append(nextGroups, JoinRequestGroupInput{
				GroupID: group.group,
				Cursor:  stringPtr(encodeCursor(valueOrPointer(page.last, group.cursor.after), group.cursor.before)),
			})
		}
	}
	out := FetchJoinRequestsOutput{Requests: items}
	if len(nextGroups) > 0 {
		out.Next = &FetchJoinRequestsNext{Groups: nextGroups, Limit: limit}
	}
	return out, nil
}

func (a *Adapter) PostMessage(input PostMessageInput, caller string) (PostMessageOutput, error) {
	if err := a.checkRequest(caller, "postGroupMessage"); err != nil {
		return PostMessageOutput{}, err
	}
	if err := requireIdentifier(input.GroupID, "gid"); err != nil {
		return PostMessageOutput{}, err
	}
	if err := requireNonEmpty(input.B64, "msg_64"); err != nil {
		return PostMessageOutput{}, err
	}
	if err := requireBase64Length(input.B64, maxMLSBytes, "msg_64"); err != nil {
		return PostMessageOutput{}, err
	}
	if err := a.chargeInbound("msg_post", len(input.B64)); err != nil {
		return PostMessageOutput{}, err
	}
	raw, err := decodeBase64(input.B64)
	if err != nil || len(raw) > maxMLSBytes {
		return PostMessageOutput{}, adapterError(errInvalidMessage, errInvalidMessage)
	}
	record, err := a.coordinator.PostGroupMessage(input.GroupID, raw)
	if err != nil {
		return PostMessageOutput{}, err
	}
	return PostMessageOutput{Cursor: record.Cursor, GroupID: record.GroupID, At: record.CreatedAt}, nil
}

func (a *Adapter) FetchMessages(input FetchMessagesInput, caller string) (FetchMessagesOutput, error) {
	if err := a.checkRequest(caller, "fetchManyGroupMessages"); err != nil {
		return FetchMessagesOutput{}, err
	}
	groupNames := make([]string, len(input.Groups))
	for i, group := range input.Groups {
		groupNames[i] = group.GroupID
	}
	if err := validateGroups(groupNames); err != nil {
		return FetchMessagesOutput{}, err
	}
	if err := validatePage(input.Limit, false); err != nil {
		return FetchMessagesOutput{}, err
	}
	for _, group := range input.Groups {
		if err := requireIdentifier(group.GroupID, "gid"); err != nil {
			return FetchMessagesOutput{}, err
		}
		if err := requirePositiveCursor(group.After, "after"); err != nil {
			return FetchMessagesOutput{}, err
		}
		if err := requirePositiveCursor(group.Before, "before"); err != nil {
			return FetchMessagesOutput{}, err
		}
		if group.Before != nil && input.Limit == nil {
			return FetchMessagesOutput{}, adapterError("Invalid input", "before requires limit")
		}
	}
	if input.Limit == nil {
		groups := make([]cordn.FetchGroupMessagesInput, 0, len(input.Groups))
		for _, group := range input.Groups {
			groups = append(groups, cordn.FetchGroupMessagesInput{
				GroupID: group.GroupID, AfterCursor: group.After,
			})
		}
		records, err := a.coordinator.FetchManyGroupMessages(groups)
		if err != nil {
			return FetchMessagesOutput{}, err
		}
		items := make([]GroupMessage, 0, len(records))
		for _, record := range records {
			items = append(items, mapGroupMessage(record))
		}
		return FetchMessagesOutput{Messages: items}, nil
	}
	snapshots, err := a.coordinator.SnapshotGroupCursors(groupNames)
	if err != nil {
		return FetchMessagesOutput{}, err
	}
	type pageGroup struct {
		input  GroupInput
		before int64
	}
	groups := make([]pageGroup, 0, len(input.Groups))
	for _, group := range input.Groups {
		before := valueOr(group.Before, 0)
		if group.Before == nil {
			if snapshots[group.GroupID] == math.MaxInt64 {
				return FetchMessagesOutput{}, adapterError("Invalid input", "Invalid pagination cursor")
			}
			before = snapshots[group.GroupID] + 1
		}
		groups = append(groups, pageGroup{input: group, before: before})
	}
	limit := *input.Limit
	items := make([]GroupMessage, 0, limit)
	bytes := 0
	nextGroups := make([]GroupInput, 0)
	stopped := false
	for _, group := range groups {
		if stopped || len(items) >= limit {
			stopped = true
			group.input.Before = int64Ptr(group.before)
			nextGroups = append(nextGroups, group.input)
			continue
		}
		page, err := collectPage(limit-len(items), bytes, valueOr(group.input.After, 0),
			func(after int64, size int) ([]cordn.GroupMessage, error) {
				return a.coordinator.ListGroupMessagesPage(group.input.GroupID, after, group.before, size)
			}, func(r cordn.GroupMessage) int64 { return r.Cursor }, mapGroupMessage)
		if err != nil {
			return FetchMessagesOutput{}, err
		}
		items = append(items, page.items...)
		bytes += page.bytes
		if page.hasMore {
			stopped = true
			if page.last != nil {
				group.input.After = int64Ptr(*page.last)
			}
			group.input.Before = int64Ptr(group.before)
			nextGroups = append(nextGroups, group.input)
		}
	}
	out := FetchMessagesOutput{Messages: items}
	if len(nextGroups) > 0 {
		out.Next = &FetchMessagesInput{Groups: nextGroups, Limit: intPtr(limit)}
	}
	return out, nil
}

// MessageSink adapts to the ContextVM SDK's open-stream writer without making
// the coordinator adapter depend on a specific transport implementation.
// Write receives one complete newline-delimited record; transports own framing.
type MessageSink interface {
	Start(context.Context) bool
	Write(context.Context, string) bool
	IsActive() bool
	Close(context.Context)
}

func (a *Adapter) SubscribeMessages(ctx context.Context, input SubscribeMessagesInput, caller string, sink MessageSink) (SubscribeMessagesOutput, error) {
	if err := a.checkRequest(caller, "subscribeManyGroupMessages"); err != nil {
		return SubscribeMessagesOutput{}, err
	}
	groupNames := make([]string, len(input.Groups))
	groups := make([]cordn.FetchGroupMessagesInput, len(input.Groups))
	for i, group := range input.Groups {
		groupNames[i] = group.GroupID
		groups[i] = cordn.FetchGroupMessagesInput{
			GroupID: group.GroupID, AfterCursor: group.After,
		}
	}
	if err := validateGroups(groupNames); err != nil {
		return SubscribeMessagesOutput{}, err
	}
	for _, group := range input.Groups {
		if err := requireIdentifier(group.GroupID, "gid"); err != nil {
			return SubscribeMessagesOutput{}, err
		}
		if err := requirePositiveCursor(group.After, "after"); err != nil {
			return SubscribeMessagesOutput{}, err
		}
	}
	sub, err := a.coordinator.SubscribeMany(groups)
	if err != nil {
		return SubscribeMessagesOutput{}, err
	}
	defer sub.Abort()
	sink.Start(ctx)
	for {
		waitCtx, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
		record, err := sub.Next(waitCtx)
		cancel()
		if err != nil {
			if sub.IsAborted() {
				return SubscribeMessagesOutput{}, adapterError(errTooFarBehind, errTooFarBehind)
			}
			if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
				if !sink.IsActive() {
					return SubscribeMessagesOutput{Subscribed: true, Groups: groupNames}, nil
				}
				continue
			}
			if !sink.IsActive() {
				return SubscribeMessagesOutput{Subscribed: true, Groups: groupNames}, nil
			}
			if errors.Is(err, cordn.ErrSubscriptionClosed) {
				break
			}
			return SubscribeMessagesOutput{}, err
		}
		if !sink.Write(ctx, marshalGroupMessage(record)) {
			break
		}
	}
	if sink.IsActive() {
		sink.Close(ctx)
	}
	return SubscribeMessagesOutput{Subscribed: true, Groups: groupNames}, nil
}

const contextVMRPC = 25910

func (a *Adapter) planKeyPackageEviction(identity string, incomingLastResort bool) ([]string, error) {
	records, err := a.coordinator.ListKeyPackagesForIdentity(identity)
	if err != nil {
		return nil, err
	}
	maxPer := a.abuse.KeyPackageQuota.MaxPerIdentity
	maxLast := a.abuse.KeyPackageQuota.MaxLastResortPerIdentity
	if !incomingLastResort {
		if maxPer > 0 && len(records) >= maxPer {
			return nil, adapterError(errQuota, errQuota)
		}
		return nil, nil
	}
	lastResort := make([]cordn.KeyPackage, 0)
	for _, record := range records {
		if record.LastResort {
			lastResort = append(lastResort, record)
		}
	}
	retained := len(lastResort)
	if maxLast > 0 && retained > maxLast-1 {
		retained = maxLast - 1
	}
	regular := len(records) - len(lastResort)
	if maxPer > 0 && regular+retained+1 > maxPer {
		return nil, adapterError(errQuota, errQuota)
	}
	excess := 0
	if maxLast > 0 && len(lastResort) >= maxLast {
		excess = len(lastResort) - maxLast + 1
	}
	evictions := make([]string, 0, excess)
	for i := 0; i < excess; i++ {
		evictions = append(evictions, lastResort[i].Ref)
	}
	return evictions, nil
}

type storageCursor struct {
	after  int64
	before int64
}

func decodeCursor(value *string, initialBefore int64) (storageCursor, error) {
	if value == nil {
		return storageCursor{before: initialBefore}, nil
	}
	parts := strings.Split(*value, ":")
	if len(parts) != 2 {
		return storageCursor{}, adapterError("Invalid input", "Invalid pagination cursor")
	}
	for _, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return storageCursor{}, adapterError("Invalid input", "Invalid pagination cursor")
		}
		for _, char := range part {
			if char < '0' || char > '9' {
				return storageCursor{}, adapterError("Invalid input", "Invalid pagination cursor")
			}
		}
	}
	after, err := parseInt64(parts[0])
	if err != nil {
		return storageCursor{}, adapterError("Invalid input", "Invalid pagination cursor")
	}
	before, err := parseInt64(parts[1])
	if err != nil || after < 0 || before <= 0 {
		return storageCursor{}, adapterError("Invalid input", "Invalid pagination cursor")
	}
	return storageCursor{after: after, before: before}, nil
}

func encodeCursor(after, before int64) string { return fmt.Sprintf("%d:%d", after, before) }

func validatePage(limit *int, hasCursor bool) error {
	if hasCursor && limit == nil {
		return adapterError("Invalid input", "cursor requires limit")
	}
	if limit != nil && (*limit <= 0 || *limit > maxPageLimit) {
		return adapterError("Invalid input", fmt.Sprintf("limit must be between 1 and %d", maxPageLimit))
	}
	return nil
}

func validateGroups(groups []string) error {
	if len(groups) == 0 || len(groups) > maxGroupsPerRequest {
		return adapterError("Invalid input", fmt.Sprintf("groups must contain 1-%d entries", maxGroupsPerRequest))
	}
	seen := make(map[string]struct{}, len(groups))
	for _, group := range groups {
		if _, ok := seen[group]; ok {
			return adapterError("Invalid input", "Duplicate group id")
		}
		seen[group] = struct{}{}
	}
	return nil
}

func requireIdentifier(value, field string) error {
	if value == "" || utf8.RuneCountInString(value) > maxIdentifierChars {
		return adapterError("Invalid input", fmt.Sprintf("%s must contain 1-%d characters", field, maxIdentifierChars))
	}
	return nil
}

func requireNonEmpty(value, field string) error {
	if value == "" {
		return adapterError("Invalid input", field+" must be non-empty")
	}
	return nil
}

func requireBase64Length(value string, bytes int, field string) error {
	if len(value) > ((bytes+2)/3)*4 {
		return adapterError("Invalid input", field+" exceeds size limit")
	}
	return nil
}

func requirePositiveCursor(value *int64, field string) error {
	if value != nil && *value <= 0 {
		return adapterError("Invalid input", field+" must be a positive integer")
	}
	return nil
}

func decodeBase64(value string) ([]byte, error) {
	if strings.ContainsAny(value, "\r\n") {
		return nil, base64.CorruptInputError(0)
	}
	return base64.StdEncoding.Strict().DecodeString(value)
}

func normalizeSearch(values []string) ([]string, error) {
	if len(values) == 0 || len(values) > maxSearchKeysPerRequest {
		return nil, adapterError("Invalid input", fmt.Sprintf("search must contain 1-%d identities", maxSearchKeysPerRequest))
	}
	out := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.ToLower(strings.TrimSpace(raw))
		if len(value) == 64 {
			if _, err := hex.DecodeString(value); err == nil {
				out = append(out, value)
				continue
			}
		}
		if strings.HasPrefix(value, "npub1") && len(value) <= 90 {
			prefix, decoded, err := nip19.Decode(value)
			if err == nil && prefix == "npub" {
				if pubkey, ok := decoded.(string); ok {
					out = append(out, strings.ToLower(pubkey))
					continue
				}
			}
		}
		return nil, adapterError("Invalid input", "Invalid pubkey reference: expected a 64-char hex pubkey or an npub")
	}
	return out, nil
}

type collected[T any] struct {
	items   []T
	last    *int64
	hasMore bool
	bytes   int
}

func collectPage[T, O any](limit, initialBytes int, bound int64,
	fetch func(int64, int) ([]T, error), sequence func(T) int64, mapRecord func(T) O,
) (collected[O], error) {
	result := collected[O]{items: make([]O, 0)}
	bytes := initialBytes
	for {
		requested := min(limit-len(result.items)+1, storageBatchSize)
		batch, err := fetch(bound, requested)
		if err != nil {
			return collected[O]{}, err
		}
		batchLen := len(batch)
		stopped := false
		for _, record := range batch {
			if len(result.items) >= limit {
				result.hasMore = true
				stopped = true
				break
			}
			item := mapRecord(record)
			size, err := json.Marshal(item)
			if err != nil {
				return collected[O]{}, err
			}
			itemBytes := len(size) + 1
			if (initialBytes > 0 || len(result.items) > 0) && bytes+itemBytes > maxPageBytes {
				result.hasMore = true
				stopped = true
				break
			}
			position := sequence(record)
			if position <= 0 {
				return collected[O]{}, adapterError("Invalid input", "Storage record is missing its pagination sequence")
			}
			bound = position
			last := position
			result.last = &last
			bytes += itemBytes
			result.items = append(result.items, item)
		}
		if stopped || batchLen < requested {
			break
		}
	}
	result.bytes = bytes - initialBytes
	return result, nil
}

func mapKeyPackage(record cordn.KeyPackageMetadata) AvailableKeyPackage {
	return AvailableKeyPackage{Pubkey: record.StablePubkey, Ref: record.Ref, LastResort: record.LastResort, At: record.PublishedAt}
}

func mapWelcome(record cordn.Welcome) PendingWelcome {
	return PendingWelcome{Ref: record.KeyPackageRef, B64: base64.StdEncoding.EncodeToString(record.Bytes), At: record.CreatedAt, After: record.JoinAfterCursor}
}

func mapWelcomes(records []cordn.Welcome) []PendingWelcome {
	out := make([]PendingWelcome, 0, len(records))
	for _, record := range records {
		out = append(out, mapWelcome(record))
	}
	return out
}

func mapJoinRequest(record cordn.JoinRequest) JoinRequest {
	return JoinRequest{Pubkey: record.RequesterPubkey, Ref: record.KeyPackageRef, At: record.CreatedAt, GroupID: record.GroupID}
}

func mapGroupMessage(record cordn.GroupMessage) GroupMessage {
	return GroupMessage{Cursor: record.Cursor, GroupID: record.GroupID, B64: base64.StdEncoding.EncodeToString(record.Bytes), At: record.CreatedAt}
}

func marshalGroupMessage(record cordn.GroupMessage) string {
	wire, _ := json.Marshal(mapGroupMessage(record))
	return string(wire) + "\n"
}

func marshalNostrEvent(event *nostr.Event) ([]byte, error) {
	tags := make([][]string, len(event.Tags))
	for i, tag := range event.Tags {
		tags[i] = append([]string(nil), tag...)
	}
	return json.Marshal(NostrEvent{
		ID: event.ID, Pubkey: event.PubKey, CreatedAt: int64(event.CreatedAt),
		Kind: int64(event.Kind), Tags: tags, Content: event.Content, Sig: event.Sig,
	})
}

func validStoredEvent(event NostrEvent) bool {
	if event.ID == "" || event.Pubkey == "" || event.Sig == "" {
		return false
	}
	return true
}

func cloneStrings(values []string) []string {
	if values == nil {
		return nil
	}
	return append([]string(nil), values...)
}

func stringPtr(value string) *string { return &value }
func intPtr(value int) *int          { return &value }
func int64Ptr(value int64) *int64    { return &value }

func valueOr(value *int64, fallback int64) int64 {
	if value != nil {
		return *value
	}
	return fallback
}

func valueOrPointer(value *int64, fallback int64) int64 {
	if value != nil {
		return *value
	}
	return fallback
}

func parseInt64(value string) (int64, error) {
	return strconv.ParseInt(value, 10, 64)
}
