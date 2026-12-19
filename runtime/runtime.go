package runtime

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	cordn "github.com/Cordn-msg/cordn-go"
	cordnserver "github.com/Cordn-msg/cordn-go/server"
	"github.com/Cordn-msg/cordn-go/storage"
	"github.com/Cordn-msg/cordn-go/transport/relay"
	"github.com/nbd-wtf/go-nostr"
)

var (
	ErrAlreadyStarted           = errors.New("cordn runtime has already been started")
	ErrNotStarted               = errors.New("cordn runtime has not been started")
	ErrClosed                   = errors.New("cordn runtime is closed")
	ErrAnnouncementsUnsupported = errors.New("public server announcements are not implemented; keep CORDN_ANNOUNCED=false")
)

type expiredRecordCleaner interface {
	DeleteExpired(threshold int64) (welcomes, joinRequests int64, err error)
}

type Runtime struct {
	config      Config
	publicKey   string
	cleaner     expiredRecordCleaner
	coordinator *cordn.Coordinator
	adapter     *cordnserver.Adapter
	contextVM   *cordnserver.ContextVMServer
	relayPool   *relay.Pool

	mu           sync.Mutex
	started      bool
	closed       bool
	workerCancel context.CancelFunc
	workerWG     sync.WaitGroup
	closeDone    chan struct{}
	closeErr     error
	errors       chan error
}

// New constructs the same stack used by the standalone command and embedded
// hosts. Runtime owns and closes any injected Store.
func New(config Config) (*Runtime, error) {
	if config.Announced {
		return nil, ErrAnnouncementsUnsupported
	}
	if len(config.RelayURLs) == 0 {
		return nil, errors.New("at least one relay URL must be configured")
	}
	if config.MaxAgeMillis < 0 || config.CleanupInterval < 0 {
		return nil, errors.New("retention age and cleanup interval cannot be negative")
	}
	if config.Store == nil {
		if config.Storage.Backend != StorageSQLite && config.Storage.Backend != StorageMemory {
			return nil, errors.New("storage backend must be memory or sqlite")
		}
		if config.Storage.Backend == StorageSQLite && config.Storage.SQLitePath == "" {
			return nil, errors.New("SQLite path must be explicit")
		}
		if config.Storage.Synchronous == "" {
			config.Storage.Synchronous = storage.Normal
		}
		if config.Storage.Synchronous != storage.Normal && config.Storage.Synchronous != storage.Full {
			return nil, errors.New("SQLite synchronous setting must be NORMAL or FULL")
		}
	}

	privateKey := config.ServerPrivateKey
	if privateKey == "" {
		privateKey = nostr.GeneratePrivateKey()
	}
	publicKey, err := nostr.GetPublicKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("invalid ContextVM private key: %w", err)
	}
	if config.RelayQueueCapacity < 0 || config.RequiredReadyRelays < 0 {
		return nil, errors.New("relay queue capacity and readiness count cannot be negative")
	}
	if config.AbuseProtection.RateLimit.RefillPerMinute < 0 ||
		config.AbuseProtection.RateLimit.Burst < 0 ||
		config.AbuseProtection.RateLimit.IdleTTLMillis < 0 ||
		config.AbuseProtection.InboundByteRate.RefillPerMinute < 0 ||
		config.AbuseProtection.InboundByteRate.Burst < 0 {
		return nil, errors.New("rate-limit values cannot be negative")
	}

	authKey := ""
	if config.RelayAuth {
		authKey = privateKey
	}
	var contextVM *cordnserver.ContextVMServer
	relayPool, err := relay.NewPool(relay.Config{
		RelayURLs: config.RelayURLs, ServerPubkey: publicKey, AuthPrivateKey: authKey,
		RequiredReadyRelays: config.RequiredReadyRelays,
		Workers:             1,
		QueueCapacity:       config.RelayQueueCapacity,
		SubscriptionName:    "cordn-go",
	}, func(ctx context.Context, event nostr.Event) error {
		if contextVM == nil {
			return errors.New("ContextVM runtime is not initialized")
		}
		_, err := contextVM.HandleEvent(ctx, event)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("creating relay supervisor: %w", err)
	}

	store, err := openStore(config)
	if err != nil {
		return nil, err
	}
	cleaner, canClean := store.(expiredRecordCleaner)
	if config.MaxAgeMillis > 0 && config.CleanupInterval > 0 && !canClean {
		_ = store.Close()
		return nil, errors.New("configured storage does not support welcome/join-request age cleanup")
	}
	coordinator := cordn.NewCoordinator(store, nil)
	adapter := cordnserver.NewAdapter(coordinator, config.AbuseProtection, nil)
	mcp := cordnserver.NewMCPServerWithAuthorizer(
		adapter, config.ServerInfo, config.AuthorizeRequest,
	)
	contextVM, err = cordnserver.NewContextVMServer(mcp, privateKey, relayPool, config.ContextVM)
	if err != nil {
		adapter.Close()
		_ = coordinator.Close()
		return nil, fmt.Errorf("creating ContextVM server: %w", err)
	}
	return &Runtime{
		config: config, publicKey: publicKey, cleaner: cleaner,
		coordinator: coordinator, adapter: adapter, contextVM: contextVM, relayPool: relayPool,
		closeDone: make(chan struct{}), errors: make(chan error, 32),
	}, nil
}

// NewEmbedded requires a stable server key and explicit loopback relay URLs.
// Built-in SQLite storage also needs an explicit path and defaults to FULL
// synchronous mode for organization deployments.
func NewEmbedded(config Config) (*Runtime, error) {
	if strings.TrimSpace(config.ServerPrivateKey) == "" {
		return nil, errors.New("embedded Cordn runtime requires an explicit server private key")
	}
	if len(config.RelayURLs) == 0 {
		return nil, errors.New("embedded Cordn runtime requires explicit loopback relay URLs")
	}
	for _, relayURL := range config.RelayURLs {
		parsed, err := url.Parse(relayURL)
		if err != nil || (!config.AllowPublicRelays && !isLoopbackHost(parsed.Hostname())) {
			return nil, errors.New("embedded Cordn runtime only supports loopback relay URLs")
		}
	}
	if config.Storage.Synchronous == "" {
		config.Storage.Synchronous = storage.Full
	}
	return New(config)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func openStore(config Config) (cordn.Storage, error) {
	if config.Store != nil {
		return config.Store, nil
	}
	if config.Storage.Backend == StorageMemory {
		return storage.NewMemory(), nil
	}
	path := config.Storage.SQLitePath
	if config.Storage.Backend == StorageSQLite && path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("creating SQLite data directory: %w", err)
		}
	}
	store, err := storage.Open(path, config.Storage.Synchronous)
	if err != nil {
		return nil, fmt.Errorf("opening Cordn SQLite store: %w", err)
	}
	return store, nil
}

func (r *Runtime) PublicKey() string { return r.publicKey }

func (r *Runtime) RelayStats() relay.Stats { return r.relayPool.Stats() }

func (r *Runtime) ContextVMStats() cordnserver.ContextVMStats { return r.contextVM.Stats() }

func (r *Runtime) ActiveStreams() int { return r.contextVM.ActiveStreams() }

func (r *Runtime) ActiveTransfers() int { return r.contextVM.ActiveTransfers() }

func (r *Runtime) RelayErrors() <-chan relay.RelayError { return r.relayPool.Errors() }

func (r *Runtime) ContextVMErrors() <-chan error { return r.contextVM.Errors() }

func (r *Runtime) Errors() <-chan error { return r.errors }

func (r *Runtime) Ready() bool { return r.relayPool.Ready() }

func (r *Runtime) Coordinator() *cordn.Coordinator { return r.coordinator }

// Start starts relay subscriptions and the bounded retention cleanup loop. It
// returns before the first EOSE; use WaitReady or StartAndWaitReady when the
// host must not advertise readiness until relay subscriptions are active.
func (r *Runtime) Start(parent context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return ErrClosed
	}
	if r.started {
		return ErrAlreadyStarted
	}
	workerCtx, cancel := context.WithCancel(parent)
	if err := r.relayPool.Start(workerCtx); err != nil {
		cancel()
		return err
	}
	r.workerCancel = cancel
	r.started = true
	if r.cleaner != nil && r.config.MaxAgeMillis > 0 && r.config.CleanupInterval > 0 {
		r.workerWG.Add(1)
		go r.cleanupLoop(workerCtx)
	}
	return nil
}

func (r *Runtime) WaitReady(ctx context.Context) error {
	r.mu.Lock()
	started, closed := r.started, r.closed
	r.mu.Unlock()
	if closed {
		return ErrClosed
	}
	if !started {
		return ErrNotStarted
	}
	return r.relayPool.WaitReady(ctx)
}

func (r *Runtime) StartAndWaitReady(ctx context.Context) error {
	if err := r.Start(ctx); err != nil {
		return err
	}
	if err := r.WaitReady(ctx); err != nil {
		_ = r.Close()
		return err
	}
	return nil
}

// Run starts the runtime, waits for relay EOSE readiness, then runs until the
// host context is canceled and shuts down all owned components.
func (r *Runtime) Run(ctx context.Context) error {
	if err := r.StartAndWaitReady(ctx); err != nil {
		return err
	}
	<-ctx.Done()
	return r.Close()
}

func (r *Runtime) cleanupLoop(ctx context.Context) {
	defer r.workerWG.Done()
	ticker := time.NewTicker(r.config.CleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			threshold := time.Now().UnixMilli() - r.config.MaxAgeMillis
			if _, _, err := r.cleaner.DeleteExpired(threshold); err != nil {
				select {
				case r.errors <- fmt.Errorf("Cordn record cleanup: %w", err):
				default:
				}
			}
		}
	}
}

func (r *Runtime) Close() error {
	r.mu.Lock()
	if r.closed {
		done := r.closeDone
		r.mu.Unlock()
		<-done
		r.mu.Lock()
		err := r.closeErr
		r.mu.Unlock()
		return err
	}
	r.closed = true
	cancel := r.workerCancel
	started := r.started
	r.mu.Unlock()

	// Keep relays alive while best-effort abort controls are published.
	r.contextVM.Close()
	if cancel != nil {
		cancel()
	}
	if started {
		r.relayPool.Close()
	}
	r.adapter.Close()
	r.workerWG.Wait()
	err := r.coordinator.Close()
	close(r.errors)

	r.mu.Lock()
	r.closeErr = err
	close(r.closeDone)
	r.mu.Unlock()
	return err
}
