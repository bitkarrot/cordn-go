package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	cordn "github.com/bitkarrot/cordn-go"
	"github.com/bitkarrot/cordn-go/internal/contextvm"
	"github.com/bitkarrot/cordn-go/storage"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/nbd-wtf/go-nostr"
)

func TestReadConfigDefaultsAndOverrides(t *testing.T) {
	defaults, err := ReadConfig(map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	if defaults.Storage.Backend != StorageSQLite || defaults.Storage.SQLitePath != "" ||
		defaults.Storage.Synchronous != "" || defaults.ServerInfo.Name != "cordn-server" ||
		len(defaults.RelayURLs) != 0 ||
		defaults.Announced || defaults.MaxAgeMillis != defaultMaxAgeMillis ||
		!defaults.ContextVM.Capabilities.OpenStream || !defaults.ContextVM.Capabilities.OversizedTransfer {
		t.Fatalf("unexpected runtime defaults: %+v", defaults)
	}

	config, err := ReadConfig(map[string]string{
		"CORDN_SERVER_PRIVATE_KEY":                        " private-key ",
		"CORDN_RELAY_URLS":                                " ws://127.0.0.1:7777, wss://relay.internal ",
		"CORDN_RELAY_AUTH":                                "1",
		"CORDN_REQUIRED_READY_RELAYS":                     "1",
		"CORDN_SERVER_NAME":                               "private-cordn",
		"CORDN_SERVER_ABOUT":                              "Private MLS coordinator",
		"CORDN_SERVER_WEBSITE":                            "https://acme.example",
		"CORDN_STORAGE_BACKEND":                           "sqlite",
		"CORDN_SQLITE_PATH":                               "data/cordn.sqlite",
		"CORDN_SQLITE_SYNCHRONOUS":                        "full",
		"CORDN_RATE_LIMIT_ENABLED":                        "false",
		"CORDN_RATE_LIMIT_REFILL_PER_MINUTE":              "42",
		"CORDN_RATE_LIMIT_BURST":                          "80",
		"CORDN_RATE_LIMIT_IDLE_TTL_SECONDS":               "900",
		"CORDN_INBOUND_BYTE_LIMIT_ENABLED":                "0",
		"CORDN_MAX_INBOUND_BYTES_PER_MINUTE":              "2048",
		"CORDN_MAX_INBOUND_BYTES_BURST":                   "512",
		"CORDN_MAX_KEY_PACKAGES_PER_IDENTITY":             "12",
		"CORDN_MAX_LAST_RESORT_KEY_PACKAGES_PER_IDENTITY": "2",
		"CORDN_LOG_ABUSE_REJECTIONS":                      "0",
		"CORDN_MAX_AGE_DAYS":                              "3",
		"CORDN_OPEN_STREAM_ENABLED":                       "false",
		"CORDN_OVERSIZED_TRANSFER_ENABLED":                "true",
		"CORDN_OPEN_STREAM_IDLE_TIMEOUT_SECONDS":          "75",
		"CORDN_OPEN_STREAM_PROBE_TIMEOUT_SECONDS":         "90",
		"CORDN_RELAY_QUEUE_CAPACITY":                      "64",
	})
	if err != nil {
		t.Fatal(err)
	}
	if config.ServerPrivateKey != "private-key" || len(config.RelayURLs) != 2 ||
		config.RelayURLs[0] != "ws://127.0.0.1:7777" || !config.RelayAuth ||
		config.RequiredReadyRelays != 1 || config.ServerInfo.Name != "private-cordn" ||
		config.ServerInfo.Instructions != "Private MLS coordinator" ||
		config.ServerInfo.Website != "https://acme.example" ||
		config.Storage.SQLitePath != "data/cordn.sqlite" || config.Storage.Synchronous != "FULL" ||
		config.AbuseProtection.RateLimit.Enabled ||
		config.AbuseProtection.RateLimit.RefillPerMinute != 42 ||
		config.AbuseProtection.RateLimit.Burst != 80 ||
		config.AbuseProtection.RateLimit.IdleTTLMillis != 900_000 ||
		config.AbuseProtection.InboundByteRate.Enabled ||
		config.AbuseProtection.InboundByteRate.RefillPerMinute != 2048 ||
		config.AbuseProtection.InboundByteRate.Burst != 512 ||
		config.AbuseProtection.KeyPackageQuota.MaxPerIdentity != 12 ||
		config.AbuseProtection.KeyPackageQuota.MaxLastResortPerIdentity != 2 ||
		config.AbuseProtection.LogRejections || config.MaxAgeMillis != 3*defaultMaxAgeMillis/30 ||
		config.ContextVM.Capabilities.OpenStream ||
		!config.ContextVM.Capabilities.OversizedTransfer ||
		config.ContextVM.OpenStreamIdleTimeout != 75*time.Second ||
		config.ContextVM.OpenStreamProbeTimeout != 90*time.Second ||
		config.RelayQueueCapacity != 64 {
		t.Fatalf("runtime overrides were not parsed: %+v", config)
	}
}

func TestReadConfigRejectsInvalidValues(t *testing.T) {
	for _, env := range []map[string]string{
		{"CORDN_STORAGE_BACKEND": "turso"},
		{"CORDN_SQLITE_SYNCHRONOUS": "turbo"},
		{"CORDN_RATE_LIMIT_ENABLED": "yes"},
		{"CORDN_MAX_AGE_DAYS": "-1"},
		{"CORDN_OPEN_STREAM_IDLE_TIMEOUT_SECONDS": "0"},
		{"CORDN_RELAY_QUEUE_CAPACITY": "0"},
	} {
		if _, err := ReadConfig(env); err == nil {
			t.Fatalf("accepted invalid config: %v", env)
		}
	}
}

func TestLoadDotEnvFilesPreservesProcessValuesAndFirstFile(t *testing.T) {
	base := fmt.Sprintf("CORDN_TEST_%d", time.Now().UnixNano())
	processKey, fileKey := base+"_PROCESS", base+"_FILE"
	t.Setenv(processKey, "from-process")
	t.Cleanup(func() { _ = os.Unsetenv(fileKey) })

	dir := t.TempDir()
	first := filepath.Join(dir, ".env")
	second := filepath.Join(dir, ".env.local")
	if err := os.WriteFile(first, []byte(fmt.Sprintf(
		"export %s='from-file'\n%s=first\n# ignored\n1BAD=value\n", processKey, fileKey,
	)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte(fileKey+"=second\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := LoadDotEnvFiles(first, second); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv(processKey); got != "from-process" {
		t.Fatalf("process environment was overwritten: %q", got)
	}
	if got := os.Getenv(fileKey); got != "first" {
		t.Fatalf("later env file overwrote first value: %q", got)
	}
}

func TestOpenStoreMemoryUsesIndependentBackend(t *testing.T) {
	config := DefaultConfig()
	config.Storage.Backend = StorageMemory
	config.Storage.SQLitePath = filepath.Join(t.TempDir(), "must-not-exist.sqlite")

	store, err := openStore(config)
	if err != nil {
		t.Fatal(err)
	}
	memory, ok := store.(*storage.Memory)
	if !ok {
		t.Fatalf("memory backend resolved to %T", store)
	}
	if err := memory.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(config.Storage.SQLitePath); !os.IsNotExist(err) {
		t.Fatalf("memory backend created a SQLite file: %v", err)
	}
}

func TestStandaloneSQLiteDefaultsToNormal(t *testing.T) {
	config := DefaultConfig()
	config.RelayURLs = []string{"ws://127.0.0.1:7777"}
	config.Storage.SQLitePath = filepath.Join(t.TempDir(), "cordn.sqlite")
	config.MaxAgeMillis = 0
	config.CleanupInterval = 0

	runtime, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.config.Storage.Synchronous != storage.Normal {
		t.Fatalf("standalone SQLite durability=%q, want NORMAL by default", runtime.config.Storage.Synchronous)
	}
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestNewEmbeddedRequiresLoopbackAndAnnouncementsAreUnsupported(t *testing.T) {
	if _, err := NewEmbedded(DefaultConfig()); err == nil {
		t.Fatal("embedded runtime accepted missing relay configuration")
	}
	config := DefaultConfig()
	config.RelayURLs = []string{"ws://127.0.0.1:7777"}
	if _, err := NewEmbedded(config); err == nil {
		t.Fatal("embedded runtime accepted a missing stable server key")
	}
	config.ServerPrivateKey = nostr.GeneratePrivateKey()
	if _, err := NewEmbedded(config); err == nil {
		t.Fatal("embedded runtime accepted an implicit SQLite path")
	}
	config.RelayURLs = []string{"wss://relay.contextvm.org/"}
	if _, err := NewEmbedded(config); err == nil {
		t.Fatal("embedded runtime accepted a non-loopback relay")
	}
	config.RelayURLs = []string{"wss://relay.damus.io/"}
	if _, err := NewEmbedded(config); err == nil {
		t.Fatal("embedded runtime accepted a public relay")
	}
	config.RelayURLs = []string{"ws://127.0.0.1:7777"}
	config.Storage.SQLitePath = filepath.Join(t.TempDir(), "cordn.sqlite")
	embedded, err := NewEmbedded(config)
	if err != nil {
		t.Fatalf("embedded runtime rejected loopback relay: %v", err)
	}
	if embedded.config.Storage.Synchronous != storage.Full {
		t.Fatalf("embedded runtime durability=%q, want FULL by default", embedded.config.Storage.Synchronous)
	}
	if err := embedded.Close(); err != nil {
		t.Fatal(err)
	}
	config = DefaultConfig()
	config.Announced = true
	if _, err := New(config); err != ErrAnnouncementsUnsupported {
		t.Fatalf("public announcement config error: %v", err)
	}
}

func TestRuntimeStartsOnEOSEHandlesEncryptedPingAndCloses(t *testing.T) {
	serverSecret := nostr.GeneratePrivateKey()
	serverPubkey, err := nostr.GetPublicKey(serverSecret)
	if err != nil {
		t.Fatal(err)
	}
	relayFixture, relayURL := newRuntimeTestRelay(t)
	config := DefaultConfig()
	config.ServerPrivateKey = serverSecret
	config.RelayURLs = []string{relayURL}
	config.Storage.Backend = StorageMemory
	config.MaxAgeMillis = 0
	config.CleanupInterval = 0
	runtime, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.PublicKey() != serverPubkey {
		t.Fatalf("runtime identity changed: got %s want %s", runtime.PublicKey(), serverPubkey)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := runtime.StartAndWaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	if !runtime.Ready() || runtime.RelayStats().ReadyRelays != 1 {
		t.Fatalf("runtime reported ready without EOSE: %+v", runtime.RelayStats())
	}

	clientSecret := nostr.GeneratePrivateKey()
	clientPubkey, err := nostr.GetPublicKey(clientSecret)
	if err != nil {
		t.Fatal(err)
	}
	inner := nostr.Event{
		CreatedAt: nostr.Now(), Kind: contextvm.RPC,
		Tags:    nostr.Tags{{"p", serverPubkey}},
		Content: `{"jsonrpc":"2.0","id":"runtime-ping","method":"ping"}`,
	}
	if err := inner.Sign(clientSecret); err != nil {
		t.Fatal(err)
	}
	outer, err := contextvm.Wrap(inner, serverPubkey, contextvm.Ephemeral)
	if err != nil {
		t.Fatal(err)
	}
	client, _, err := websocket.Dial(ctx, relayURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseNow()
	if err := wsjson.Write(ctx, client, []any{"EVENT", outer}); err != nil {
		t.Fatal(err)
	}

	for {
		select {
		case event := <-relayFixture.events:
			if event.Tags.FindWithValue("p", clientPubkey) == nil {
				continue
			}
			response, err := contextvm.Open(event, clientSecret)
			if err != nil {
				t.Fatal(err)
			}
			var body struct {
				ID     json.RawMessage `json:"id"`
				Result map[string]any  `json:"result"`
			}
			if err := json.Unmarshal([]byte(response.Content), &body); err != nil {
				t.Fatal(err)
			}
			if string(body.ID) != `"runtime-ping"` || body.Result == nil {
				t.Fatalf("runtime returned the wrong response: %s", response.Content)
			}
			if err := runtime.Close(); err != nil {
				t.Fatal(err)
			}
			if err := runtime.Close(); err != nil {
				t.Fatalf("second close was not idempotent: %v", err)
			}
			if runtime.Ready() {
				t.Fatal("runtime remained ready after close")
			}
			return
		case err := <-runtime.ContextVMErrors():
			t.Fatalf("ContextVM runtime: %v", err)
		case err := <-runtime.RelayErrors():
			t.Fatalf("relay runtime: %v: %v", err, err.Unwrap())
		case <-ctx.Done():
			t.Fatal("runtime did not publish an encrypted ping response")
		}
	}
}

func TestRuntimeCleansExpiredQueuesAndStopsCleanupOnClose(t *testing.T) {
	store, err := storage.Open(":memory:", storage.Normal)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour).UnixMilli()
	if _, err := store.StoreWelcome(cordn.Welcome{
		TargetPubkey: "target", KeyPackageRef: "ref", Bytes: []byte{1}, CreatedAt: old,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.StoreJoinRequest(cordn.JoinRequest{
		GroupID: "group", RequesterPubkey: "requester", KeyPackageRef: "ref", CreatedAt: old,
	}); err != nil {
		t.Fatal(err)
	}

	_, relayURL := newRuntimeTestRelay(t)
	config := DefaultConfig()
	config.RelayURLs = []string{relayURL}
	config.Store = store
	config.MaxAgeMillis = 1
	config.CleanupInterval = 10 * time.Millisecond
	runtime, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := runtime.StartAndWaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	for {
		welcomes, welcomeErr := store.FetchWelcomes("target", nil)
		joins, joinErr := store.FetchJoinRequests("group", nil)
		if welcomeErr != nil || joinErr != nil {
			t.Fatalf("read after cleanup: welcomes=%v joins=%v", welcomeErr, joinErr)
		}
		if len(welcomes) == 0 && len(joins) == 0 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("cleanup did not expire records: welcomes=%d joins=%d", len(welcomes), len(joins))
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
}

type runtimeTestRelay struct {
	mu     sync.Mutex
	subs   map[*websocket.Conn]map[string]nostr.Filters
	events chan nostr.Event
}

func newRuntimeTestRelay(t *testing.T) (*runtimeTestRelay, string) {
	t.Helper()
	relay := &runtimeTestRelay{
		subs:   make(map[*websocket.Conn]map[string]nostr.Filters),
		events: make(chan nostr.Event, 16),
	}
	httpServer := httptest.NewServer(relay)
	t.Cleanup(httpServer.Close)
	return relay, "ws" + strings.TrimPrefix(httpServer.URL, "http")
}

func (r *runtimeTestRelay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	conn, err := websocket.Accept(w, req, nil)
	if err != nil {
		return
	}
	defer conn.CloseNow()
	r.mu.Lock()
	r.subs[conn] = make(map[string]nostr.Filters)
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.subs, conn)
		r.mu.Unlock()
	}()

	parser := nostr.NewMessageParser()
	for {
		_, raw, err := conn.Read(req.Context())
		if err != nil {
			return
		}
		message, err := parser.ParseMessage(string(raw))
		if err != nil {
			return
		}
		switch envelope := message.(type) {
		case *nostr.ReqEnvelope:
			r.mu.Lock()
			r.subs[conn][envelope.SubscriptionID] = envelope.Filters
			r.mu.Unlock()
			if err := runtimeRelayWrite(conn, []any{"EOSE", envelope.SubscriptionID}); err != nil {
				return
			}
		case *nostr.CloseEnvelope:
			r.mu.Lock()
			delete(r.subs[conn], string(*envelope))
			r.mu.Unlock()
		case *nostr.EventEnvelope:
			event := envelope.Event
			select {
			case r.events <- event:
			default:
			}
			_ = runtimeRelayWrite(conn, []any{"OK", event.ID, true, ""})
			r.broadcast(event)
		}
	}
}

func (r *runtimeTestRelay) broadcast(event nostr.Event) {
	type target struct {
		conn *websocket.Conn
		sub  string
	}
	var targets []target
	r.mu.Lock()
	for conn, subscriptions := range r.subs {
		for id, filters := range subscriptions {
			if filters.Match(&event) {
				targets = append(targets, target{conn: conn, sub: id})
			}
		}
	}
	r.mu.Unlock()
	for _, target := range targets {
		_ = runtimeRelayWrite(target.conn, []any{"EVENT", target.sub, event})
	}
}

func runtimeRelayWrite(conn *websocket.Conn, message any) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return wsjson.Write(ctx, conn, message)
}
