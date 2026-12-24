package relay

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bitkarrot/cordn-go/internal/contextvm"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip42"
)

var (
	ErrAlreadyStarted = errors.New("relay pool has already been started")
	ErrNotStarted     = errors.New("relay pool is not running")
	ErrStopped        = errors.New("relay pool has stopped")
	ErrNoActiveRelays = errors.New("no active relay connections")
	ErrInvalidEvent   = errors.New("refusing to publish an invalid Nostr event")
)

type Config struct {
	RelayURLs           []string
	ServerPubkey        string
	AuthPrivateKey      string
	RequiredReadyRelays int

	Workers          int
	QueueCapacity    int
	ReadLimit        int64
	DialTimeout      time.Duration
	WriteTimeout     time.Duration
	PingInterval     time.Duration
	PingTimeout      time.Duration
	BackoffInitial   time.Duration
	BackoffMaximum   time.Duration
	SubscriptionName string
}

type Handler func(context.Context, nostr.Event) error

type RelayError struct {
	RelayIndex int
	Operation  string
	cause      error
}

func (e RelayError) Error() string {
	return fmt.Sprintf("relay %d %s failed", e.RelayIndex, e.Operation)
}

func (e RelayError) Unwrap() error { return e.cause }

type inboundEvent struct {
	relayIndex int
	event      nostr.Event
}

type Pool struct {
	config  Config
	handler Handler
	inbound chan inboundEvent
	errors  chan RelayError

	mu           sync.Mutex
	connections  map[int]*relayConn
	readyChanged chan struct{}
	started      bool
	stopped      bool
	cancel       context.CancelFunc
	done         chan struct{}
	wg           sync.WaitGroup
	published    atomic.Uint64
	received     atomic.Uint64
	reconnects   atomic.Uint64
	authRequests atomic.Uint64
}

type Stats struct {
	ActiveRelays        int
	ReadyRelays         int
	RequiredReadyRelays int
	ReceivedEvents      uint64
	Published           uint64
	Reconnects          uint64
	AuthRequests        uint64
}

func NewPool(config Config, handler Handler) (*Pool, error) {
	if handler == nil {
		return nil, errors.New("relay event handler is required")
	}
	if len(config.RelayURLs) == 0 {
		return nil, errors.New("at least one relay URL is required")
	}
	decodedPubkey, keyErr := hex.DecodeString(config.ServerPubkey)
	if keyErr != nil || len(decodedPubkey) != 32 {
		return nil, errors.New("server pubkey must be a 32-byte hex key")
	}
	config.ServerPubkey = strings.ToLower(config.ServerPubkey)
	if config.AuthPrivateKey != "" {
		authPubkey, err := nostr.GetPublicKey(config.AuthPrivateKey)
		if err != nil || authPubkey != strings.ToLower(config.ServerPubkey) {
			return nil, errors.New("relay auth private key must match the server pubkey")
		}
	}
	if len(config.RelayURLs) > 32 {
		return nil, errors.New("at most 32 relay URLs may be configured")
	}
	seenURLs := make(map[string]struct{}, len(config.RelayURLs))
	urls := make([]string, 0, len(config.RelayURLs))
	for index, raw := range config.RelayURLs {
		parsed, err := url.Parse(raw)
		if err != nil || (parsed.Scheme != "ws" && parsed.Scheme != "wss") || parsed.Host == "" {
			return nil, fmt.Errorf("invalid relay URL at index %d", index)
		}
		normalized := strings.TrimRight(raw, "/")
		if _, exists := seenURLs[normalized]; exists {
			return nil, fmt.Errorf("duplicate relay URL at index %d", index)
		}
		seenURLs[normalized] = struct{}{}
		urls = append(urls, normalized)
	}
	config.RelayURLs = urls
	if config.Workers == 0 {
		config.Workers = min(max(runtime.GOMAXPROCS(0), 2), 16)
	}
	if config.RequiredReadyRelays == 0 {
		config.RequiredReadyRelays = len(config.RelayURLs)
	}
	if config.QueueCapacity == 0 {
		config.QueueCapacity = 512
	}
	if config.ReadLimit == 0 {
		config.ReadLimit = 1 << 20
	}
	if config.DialTimeout == 0 {
		config.DialTimeout = 10 * time.Second
	}
	if config.WriteTimeout == 0 {
		config.WriteTimeout = 10 * time.Second
	}
	if config.PingInterval == 0 {
		config.PingInterval = 30 * time.Second
	}
	if config.PingTimeout == 0 {
		config.PingTimeout = 10 * time.Second
	}
	if config.BackoffInitial == 0 {
		config.BackoffInitial = 250 * time.Millisecond
	}
	if config.BackoffMaximum == 0 {
		config.BackoffMaximum = 30 * time.Second
	}
	if config.SubscriptionName == "" {
		config.SubscriptionName = "cordn-go"
	}
	if config.Workers < 1 || config.Workers > 64 || config.RequiredReadyRelays < 1 ||
		config.RequiredReadyRelays > len(config.RelayURLs) || config.QueueCapacity < 1 || config.QueueCapacity > 100_000 ||
		config.ReadLimit < 1024 || config.ReadLimit > 16<<20 ||
		config.DialTimeout <= 0 || config.WriteTimeout <= 0 ||
		config.PingInterval <= 0 || config.PingTimeout <= 0 ||
		config.BackoffInitial <= 0 || config.BackoffMaximum < config.BackoffInitial {
		return nil, errors.New("invalid relay pool limits or timeouts")
	}
	return &Pool{
		config: config, handler: handler, inbound: make(chan inboundEvent, config.QueueCapacity),
		errors: make(chan RelayError, 128), connections: make(map[int]*relayConn),
		readyChanged: make(chan struct{}), done: make(chan struct{}),
	}, nil
}

// Start begins relay supervisors and bounded event workers without blocking.
func (p *Pool) Start(parent context.Context) error {
	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return ErrAlreadyStarted
	}
	p.started = true
	ctx, cancel := context.WithCancel(parent)
	p.cancel = cancel
	p.wg.Add(p.config.Workers + len(p.config.RelayURLs))
	p.mu.Unlock()

	for i := 0; i < p.config.Workers; i++ {
		go p.dispatch(ctx)
	}
	for i, relayURL := range p.config.RelayURLs {
		go p.superviseRelay(ctx, i, relayURL)
	}
	go p.waitForStop(ctx)
	return nil
}

// Run starts the pool and blocks until its context is canceled.
func (p *Pool) Run(ctx context.Context) error {
	if err := p.Start(ctx); err != nil {
		return err
	}
	<-p.done
	return nil
}

func (p *Pool) waitForStop(ctx context.Context) {
	<-ctx.Done()
	p.closeConnections()
	p.wg.Wait()
	p.mu.Lock()
	p.stopped = true
	p.signalReadyChange()
	p.mu.Unlock()
	close(p.done)
}

func (p *Pool) Close() {
	p.mu.Lock()
	cancel := p.cancel
	started := p.started
	p.mu.Unlock()
	if !started {
		return
	}
	cancel()
	<-p.done
}

func (p *Pool) WaitReady(ctx context.Context) error {
	for {
		p.mu.Lock()
		if p.readyLocked() {
			p.mu.Unlock()
			return nil
		}
		if p.stopped {
			p.mu.Unlock()
			return ErrStopped
		}
		changed := p.readyChanged
		done := p.done
		p.mu.Unlock()
		select {
		case <-changed:
		case <-done:
			return ErrStopped
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (p *Pool) Ready() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.readyLocked()
}

func (p *Pool) readyLocked() bool {
	ready := 0
	for _, conn := range p.connections {
		if conn.ready.Load() {
			ready++
		}
	}
	return ready >= p.config.RequiredReadyRelays
}

func (p *Pool) Errors() <-chan RelayError { return p.errors }

func (p *Pool) Stats() Stats {
	p.mu.Lock()
	active, ready := 0, 0
	for _, conn := range p.connections {
		active++
		if conn.ready.Load() {
			ready++
		}
	}
	p.mu.Unlock()
	return Stats{
		ActiveRelays: active, ReadyRelays: ready, RequiredReadyRelays: p.config.RequiredReadyRelays,
		ReceivedEvents: p.received.Load(), Published: p.published.Load(),
		Reconnects: p.reconnects.Load(), AuthRequests: p.authRequests.Load(),
	}
}

// Publish fans out a signed event to every currently connected relay. A
// successful write to any relay is sufficient; NIP-01 OK messages are
// asynchronous and are not treated as durable delivery acknowledgements.
func (p *Pool) Publish(ctx context.Context, event nostr.Event) error {
	if !event.CheckID() {
		return ErrInvalidEvent
	}
	ok, err := event.CheckSignature()
	if err != nil || !ok {
		return ErrInvalidEvent
	}
	p.mu.Lock()
	if !p.started {
		p.mu.Unlock()
		return ErrNotStarted
	}
	if p.stopped {
		p.mu.Unlock()
		return ErrStopped
	}
	connections := make([]*relayConn, 0, len(p.connections))
	for _, conn := range p.connections {
		connections = append(connections, conn)
	}
	p.mu.Unlock()
	if len(connections) == 0 {
		return ErrNoActiveRelays
	}
	var successes atomic.Int32
	var wg sync.WaitGroup
	for _, conn := range connections {
		wg.Add(1)
		go func(conn *relayConn) {
			defer wg.Done()
			if err := conn.write(ctx, []any{"EVENT", event}); err != nil {
				p.report(conn.index, "publish", err)
				conn.close()
				return
			}
			successes.Add(1)
		}(conn)
	}
	wg.Wait()
	if successes.Load() == 0 {
		return ErrNoActiveRelays
	}
	p.published.Add(1)
	return nil
}

func (p *Pool) dispatch(ctx context.Context) {
	defer p.wg.Done()
	for {
		select {
		case item := <-p.inbound:
			if err := p.handler(ctx, item.event); err != nil {
				p.report(item.relayIndex, "handle event", err)
			}
		case <-ctx.Done():
			return
		}
	}
}

func (p *Pool) superviseRelay(ctx context.Context, index int, relayURL string) {
	defer p.wg.Done()
	backoff := p.config.BackoffInitial
	for ctx.Err() == nil {
		connectedAt := time.Now()
		conn, err := p.connect(ctx, index, relayURL)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			p.report(index, "connect", err)
			if !waitContext(ctx, backoff) {
				return
			}
			backoff = nextBackoff(backoff, p.config.BackoffMaximum)
			continue
		}
		if backoff != p.config.BackoffInitial {
			p.reconnects.Add(1)
		}
		p.addConnection(conn)
		err = conn.readLoop(ctx)
		p.removeConnection(conn)
		if ctx.Err() != nil {
			conn.closeGracefully()
			return
		}
		conn.close()
		p.report(index, "connection", err)
		if time.Since(connectedAt) >= time.Minute {
			backoff = p.config.BackoffInitial
		}
		if !waitContext(ctx, backoff) {
			return
		}
		backoff = nextBackoff(backoff, p.config.BackoffMaximum)
	}
}

func (p *Pool) connect(ctx context.Context, index int, relayURL string) (*relayConn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, p.config.DialTimeout)
	defer cancel()
	ws, _, err := websocket.Dial(dialCtx, relayURL, nil)
	if err != nil {
		return nil, err
	}
	ws.SetReadLimit(p.config.ReadLimit)
	conn := &relayConn{
		pool: p, index: index, url: relayURL, subID: fmt.Sprintf("%s-%d", p.config.SubscriptionName, index),
		ws: ws,
	}
	filter := nostr.Filter{
		Kinds: []int{contextvm.Stored, contextvm.Ephemeral},
		Tags:  nostr.TagMap{"p": {p.config.ServerPubkey}},
	}
	if err := conn.write(ctx, []any{"REQ", conn.subID, filter}); err != nil {
		conn.close()
		return nil, err
	}
	return conn, nil
}

func (p *Pool) addConnection(conn *relayConn) {
	p.mu.Lock()
	p.connections[conn.index] = conn
	p.mu.Unlock()
}

func (p *Pool) removeConnection(conn *relayConn) {
	p.mu.Lock()
	if p.connections[conn.index] == conn {
		delete(p.connections, conn.index)
		if conn.ready.Load() {
			p.signalReadyChange()
		}
	}
	p.mu.Unlock()
}

func (p *Pool) setReady(conn *relayConn) {
	p.mu.Lock()
	if p.connections[conn.index] == conn && conn.ready.CompareAndSwap(false, true) {
		p.signalReadyChange()
	}
	p.mu.Unlock()
}

func (p *Pool) signalReadyChange() {
	close(p.readyChanged)
	p.readyChanged = make(chan struct{})
}

func (p *Pool) closeConnections() {
	p.mu.Lock()
	connections := make([]*relayConn, 0, len(p.connections))
	for _, conn := range p.connections {
		connections = append(connections, conn)
	}
	p.mu.Unlock()
	for _, conn := range connections {
		conn.closeGracefully()
	}
}

func (p *Pool) report(index int, operation string, err error) {
	if err == nil {
		return
	}
	select {
	case p.errors <- RelayError{RelayIndex: index, Operation: operation, cause: err}:
	default:
	}
}

func waitContext(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func nextBackoff(current, maximum time.Duration) time.Duration {
	if current >= maximum/2 {
		return maximum
	}
	return time.Duration(math.Min(float64(current*2), float64(maximum)))
}

type relayConn struct {
	pool    *Pool
	index   int
	url     string
	subID   string
	ws      *websocket.Conn
	writeMu sync.Mutex
	closed  sync.Once
	ready   atomic.Bool
}

func (c *relayConn) write(ctx context.Context, message any) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	writeCtx, cancel := context.WithTimeout(ctx, c.pool.config.WriteTimeout)
	defer cancel()
	return wsjson.Write(writeCtx, c.ws, message)
}

func (c *relayConn) ping(ctx context.Context) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	pingCtx, cancel := context.WithTimeout(ctx, c.pool.config.PingTimeout)
	defer cancel()
	return c.ws.Ping(pingCtx)
}

func (c *relayConn) close() {
	c.closed.Do(func() {
		_ = c.ws.Close(websocket.StatusNormalClosure, "relay pool stopping")
	})
}

func (c *relayConn) closeGracefully() {
	c.closed.Do(func() {
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), c.pool.config.WriteTimeout)
		defer cancel()
		_ = wsjson.Write(ctx, c.ws, []any{"CLOSE", c.subID})
		_ = c.ws.Close(websocket.StatusNormalClosure, "relay pool stopping")
	})
}

func (c *relayConn) readLoop(ctx context.Context) error {
	pingCtx, cancelPing := context.WithCancel(ctx)
	pingDone := make(chan struct{})
	go func() {
		defer close(pingDone)
		ticker := time.NewTicker(c.pool.config.PingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := c.ping(pingCtx); err != nil {
					c.pool.report(c.index, "ping", err)
					c.close()
					return
				}
			case <-pingCtx.Done():
				return
			}
		}
	}()
	defer func() {
		cancelPing()
		<-pingDone
	}()

	parser := nostr.NewMessageParser()
	for {
		_, raw, err := c.ws.Read(ctx)
		if err != nil {
			return err
		}
		message, err := parser.ParseMessage(string(raw))
		if err != nil {
			c.pool.report(c.index, "parse message", err)
			continue
		}
		switch event := message.(type) {
		case *nostr.EventEnvelope:
			if event.SubscriptionID == nil || *event.SubscriptionID != c.subID {
				continue
			}
			if !event.Event.CheckID() {
				c.pool.report(c.index, "verify event id", ErrInvalidEvent)
				continue
			}
			ok, err := event.Event.CheckSignature()
			if err != nil || !ok {
				c.pool.report(c.index, "verify event signature", ErrInvalidEvent)
				continue
			}
			select {
			case c.pool.inbound <- inboundEvent{relayIndex: c.index, event: event.Event}:
				c.pool.received.Add(1)
			case <-ctx.Done():
				return ctx.Err()
			}
		case *nostr.EOSEEnvelope:
			if string(*event) == c.subID {
				c.pool.setReady(c)
			}
		case *nostr.ClosedEnvelope:
			if event.SubscriptionID == c.subID {
				return errors.New("relay closed subscription")
			}
		case *nostr.AuthEnvelope:
			if err := c.authenticate(ctx, event.Challenge); err != nil {
				return err
			}
		case *nostr.NoticeEnvelope:
			c.pool.report(c.index, "notice", errors.New("relay sent NOTICE"))
		}
	}
}

func (c *relayConn) authenticate(ctx context.Context, challenge *string) error {
	if challenge == nil || *challenge == "" || len(*challenge) > 256 {
		return errors.New("relay sent an invalid NIP-42 challenge")
	}
	if c.pool.config.AuthPrivateKey == "" {
		return errors.New("relay requires NIP-42 authentication but no auth key is configured")
	}
	event := nip42.CreateUnsignedAuthEvent(*challenge, c.pool.config.ServerPubkey, c.url)
	if err := event.Sign(c.pool.config.AuthPrivateKey); err != nil {
		return err
	}
	if err := c.write(ctx, []any{"AUTH", event}); err != nil {
		return err
	}
	c.pool.authRequests.Add(1)
	return nil
}
