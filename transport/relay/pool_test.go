package relay

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bitkarrot/cordn-go/internal/contextvm"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip42"
)

type relayFixture struct {
	t             *testing.T
	serverPubkey  string
	clientSecret  string
	challenge     string
	closeFirst    bool
	eoseDelay     time.Duration
	connections   atomic.Int32
	authenticated atomic.Bool
	published     chan nostr.Event
	handled       chan nostr.Event
	url           string
}

func newRelayFixture(t *testing.T, serverPubkey string) (*relayFixture, string) {
	t.Helper()
	fixture := &relayFixture{
		t: t, serverPubkey: serverPubkey, clientSecret: nostr.GeneratePrivateKey(),
		published: make(chan nostr.Event, 16), handled: make(chan nostr.Event, 16),
	}
	httpServer := httptest.NewServer(fixture)
	t.Cleanup(httpServer.Close)
	fixture.url = "ws" + strings.TrimPrefix(httpServer.URL, "http")
	return fixture, fixture.url
}

func (r *relayFixture) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	conn, err := websocket.Accept(w, req, nil)
	if err != nil {
		r.t.Error(err)
		return
	}
	connectionNumber := int(r.connections.Add(1))
	defer conn.CloseNow()
	parser := nostr.NewMessageParser()
	subscriptionID := ""
	for {
		_, raw, err := conn.Read(req.Context())
		if err != nil {
			return
		}
		message, err := parser.ParseMessage(string(raw))
		if err != nil {
			r.t.Errorf("relay parse: %v", err)
			return
		}
		switch envelope := message.(type) {
		case *nostr.ReqEnvelope:
			subscriptionID = envelope.SubscriptionID
			if len(envelope.Filters) != 1 ||
				!containsKind(envelope.Filters[0].Kinds, contextvm.Stored) ||
				!containsKind(envelope.Filters[0].Kinds, contextvm.Ephemeral) ||
				!slices.Contains(envelope.Filters[0].Tags["p"], r.serverPubkey) {
				r.t.Errorf("unexpected subscription filter: %+v", envelope.Filters)
				return
			}
			if r.challenge != "" {
				if err := wsjson.Write(req.Context(), conn, []any{"AUTH", r.challenge}); err != nil {
					return
				}
				continue
			}
			if r.eoseDelay > 0 {
				time.Sleep(r.eoseDelay)
			}
			if err := wsjson.Write(req.Context(), conn, []any{"EOSE", subscriptionID}); err != nil {
				return
			}
			if r.closeFirst && connectionNumber == 1 {
				time.Sleep(40 * time.Millisecond)
				return
			}
			if connectionNumber > 1 || !r.closeFirst {
				event := r.makeInboundEvent()
				if err := wsjson.Write(req.Context(), conn, []any{"EVENT", subscriptionID, event}); err != nil {
					return
				}
			}
		case *nostr.AuthEnvelope:
			if envelope.Challenge != nil {
				r.t.Errorf("client unexpectedly sent an AUTH challenge")
				return
			}
			_, ok := nip42.ValidateAuthEvent(&envelope.Event, r.challenge, r.url)
			r.authenticated.Store(ok)
			if !ok {
				r.t.Error("invalid NIP-42 auth event")
				return
			}
			if err := wsjson.Write(req.Context(), conn, []any{"EOSE", subscriptionID}); err != nil {
				return
			}
		case *nostr.EventEnvelope:
			r.published <- envelope.Event
			_ = wsjson.Write(req.Context(), conn, []any{"OK", envelope.Event.ID, true, ""})
		}
	}
}

func (r *relayFixture) makeInboundEvent() nostr.Event {
	inner := nostr.Event{
		CreatedAt: nostr.Now(), Kind: contextvm.RPC,
		Tags: nostr.Tags{{"p", r.serverPubkey}}, Content: `{"jsonrpc":"2.0","id":1,"method":"ping"}`,
	}
	if err := inner.Sign(r.clientSecret); err != nil {
		r.t.Fatal(err)
	}
	outer, err := contextvm.Wrap(inner, r.serverPubkey, contextvm.Ephemeral)
	if err != nil {
		r.t.Fatal(err)
	}
	return outer
}

func containsKind(kinds []int, kind int) bool {
	for _, candidate := range kinds {
		if candidate == kind {
			return true
		}
	}
	return false
}

func TestPoolReadinessPublishAndReconnect(t *testing.T) {
	serverSecret := nostr.GeneratePrivateKey()
	serverPubkey, err := nostr.GetPublicKey(serverSecret)
	if err != nil {
		t.Fatal(err)
	}
	relay, relayURL := newRelayFixture(t, serverPubkey)
	relay.closeFirst = true
	handled := make(chan nostr.Event, 8)
	pool, err := NewPool(Config{
		RelayURLs: []string{relayURL}, ServerPubkey: serverPubkey,
		Workers: 1, QueueCapacity: 8, PingInterval: time.Hour,
		BackoffInitial: 10 * time.Millisecond, BackoffMaximum: 40 * time.Millisecond,
	}, func(_ context.Context, event nostr.Event) error {
		handled <- event
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := pool.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pool.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, ctx, func() bool {
		return relay.connections.Load() >= 2 && pool.Ready() && pool.Stats().Reconnects >= 1
	})
	select {
	case event := <-handled:
		if event.Kind != contextvm.Ephemeral || event.Tags.FindWithValue("p", serverPubkey) == nil {
			t.Fatalf("unexpected incoming event: %+v", event)
		}
	case <-ctx.Done():
		t.Fatal("relay event was not delivered to handler")
	}

	outbound := nostr.Event{CreatedAt: nostr.Now(), Kind: 1, Content: "server publish"}
	if err := outbound.Sign(serverSecret); err != nil {
		t.Fatal(err)
	}
	if err := pool.Publish(ctx, outbound); err != nil {
		t.Fatal(err)
	}
	select {
	case received := <-relay.published:
		if received.ID != outbound.ID {
			t.Fatalf("published event id %s, want %s", received.ID, outbound.ID)
		}
	case <-ctx.Done():
		t.Fatal("relay did not receive published event")
	}
	pool.Close()
	if pool.Ready() {
		t.Fatal("relay remained ready after shutdown")
	}
	if err := pool.Publish(context.Background(), outbound); !errors.Is(err, ErrStopped) {
		t.Fatalf("publish after shutdown: %v", err)
	}
}

func TestPoolWaitsForEveryRequiredRelaySubscription(t *testing.T) {
	serverSecret := nostr.GeneratePrivateKey()
	serverPubkey, err := nostr.GetPublicKey(serverSecret)
	if err != nil {
		t.Fatal(err)
	}
	first, firstURL := newRelayFixture(t, serverPubkey)
	second, secondURL := newRelayFixture(t, serverPubkey)
	first.eoseDelay = 120 * time.Millisecond
	second.eoseDelay = 160 * time.Millisecond
	pool, err := NewPool(Config{
		RelayURLs: []string{firstURL, secondURL}, ServerPubkey: serverPubkey,
		Workers: 1, QueueCapacity: 8, PingInterval: time.Hour,
	}, func(context.Context, nostr.Event) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := pool.Start(ctx); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, ctx, func() bool {
		return first.connections.Load() > 0 && second.connections.Load() > 0
	})
	if pool.Ready() {
		t.Fatal("relay pool became ready before EOSE")
	}
	if err := pool.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	stats := pool.Stats()
	if stats.ActiveRelays != 2 || stats.ReadyRelays != 2 || stats.RequiredReadyRelays != 2 {
		t.Fatalf("unexpected multi-relay readiness: %+v", stats)
	}
	outbound := nostr.Event{CreatedAt: nostr.Now(), Kind: 1, Content: "fanout"}
	if err := outbound.Sign(serverSecret); err != nil {
		t.Fatal(err)
	}
	if err := pool.Publish(ctx, outbound); err != nil {
		t.Fatal(err)
	}
	for _, relay := range []*relayFixture{first, second} {
		select {
		case received := <-relay.published:
			if received.ID != outbound.ID {
				t.Fatalf("relay received %s, want %s", received.ID, outbound.ID)
			}
		case <-ctx.Done():
			t.Fatal("publish was not fanned out to every relay")
		}
	}
	pool.Close()
}

func TestPoolReconnectsOneRelayWhileAnotherMaintainsReadiness(t *testing.T) {
	serverSecret := nostr.GeneratePrivateKey()
	serverPubkey, err := nostr.GetPublicKey(serverSecret)
	if err != nil {
		t.Fatal(err)
	}
	first, firstURL := newRelayFixture(t, serverPubkey)
	first.closeFirst = true
	second, secondURL := newRelayFixture(t, serverPubkey)
	handled := make(chan nostr.Event, 8)
	pool, err := NewPool(Config{
		RelayURLs: []string{firstURL, secondURL}, ServerPubkey: serverPubkey,
		RequiredReadyRelays: 1, Workers: 1, QueueCapacity: 16, PingInterval: time.Hour,
		BackoffInitial: 10 * time.Millisecond, BackoffMaximum: 40 * time.Millisecond,
	}, func(_ context.Context, event nostr.Event) error {
		handled <- event
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := pool.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pool.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, ctx, func() bool {
		stats := pool.Stats()
		return first.connections.Load() >= 2 && stats.Reconnects >= 1 &&
			stats.ActiveRelays == 2 && pool.Ready()
	})

	outbound := nostr.Event{CreatedAt: nostr.Now(), Kind: 1, Content: "after reconnect"}
	if err := outbound.Sign(serverSecret); err != nil {
		t.Fatal(err)
	}
	if err := pool.Publish(ctx, outbound); err != nil {
		t.Fatal(err)
	}
	for _, relay := range []*relayFixture{first, second} {
		select {
		case received := <-relay.published:
			if received.ID != outbound.ID {
				t.Fatalf("relay received %s, want %s", received.ID, outbound.ID)
			}
		case <-ctx.Done():
			t.Fatal("reconnected pool did not fan out to every ready relay")
		}
	}
	select {
	case <-handled:
	case <-ctx.Done():
		t.Fatal("reconnected relay event was not dispatched")
	}
	pool.Close()
}

func TestPoolPerformsNIP42Authentication(t *testing.T) {
	secret := nostr.GeneratePrivateKey()
	pubkey, err := nostr.GetPublicKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	relay, relayURL := newRelayFixture(t, pubkey)
	relay.challenge = "challenge-value"
	pool, err := NewPool(Config{
		RelayURLs: []string{relayURL}, ServerPubkey: pubkey, AuthPrivateKey: secret,
		PingInterval: time.Hour,
	}, func(context.Context, nostr.Event) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := pool.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pool.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	if !relay.authenticated.Load() || pool.Stats().AuthRequests != 1 {
		t.Fatalf("auth was not completed: relay=%t stats=%+v", relay.authenticated.Load(), pool.Stats())
	}
	pool.Close()

	if _, err := NewPool(Config{
		RelayURLs: []string{relayURL}, ServerPubkey: pubkey, AuthPrivateKey: nostr.GeneratePrivateKey(),
	}, func(context.Context, nostr.Event) error { return nil }); err == nil {
		t.Fatal("mismatched relay auth key was accepted")
	}
}

func waitUntil(t *testing.T, ctx context.Context, condition func() bool) {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if condition() {
			return
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}
