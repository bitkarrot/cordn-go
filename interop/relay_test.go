package interop

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bitkarrot/cordn-go/internal/contextvm"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/nbd-wtf/go-nostr"
)

// A loopback NIP-01 test relay. It decrypts server-bound requests only to
// assert the stable/ephemeral caller split in this test.
type testRelay struct {
	t *testing.T
	sync.Mutex
	subs           map[*websocket.Conn]map[string]nostr.Filters
	stored         []nostr.Event
	requests       int
	replies        int
	replayedStored int
	pub            string
	serverSecret   string
	publishCaller  string
	messageCaller  string
}

func newRelay(t *testing.T, pub, serverSecret string) (*testRelay, string) {
	r := &testRelay{
		t: t, pub: pub, serverSecret: serverSecret,
		subs: make(map[*websocket.Conn]map[string]nostr.Filters),
	}
	server := httptest.NewServer(r)
	t.Cleanup(server.Close)
	return r, "ws" + strings.TrimPrefix(server.URL, "http")
}

func (r *testRelay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	c, err := websocket.Accept(w, req, nil)
	if err != nil {
		r.t.Error(err)
		return
	}
	defer c.CloseNow()
	r.Lock()
	r.subs[c] = make(map[string]nostr.Filters)
	r.Unlock()
	defer func() {
		r.Lock()
		delete(r.subs, c)
		r.Unlock()
	}()
	parser := nostr.NewMessageParser()
	for {
		_, raw, err := c.Read(req.Context())
		if err != nil {
			return
		}
		msg, err := parser.ParseMessage(string(raw))
		if err != nil {
			r.t.Error(err)
			return
		}
		r.route(c, msg)
	}
}

func (r *testRelay) route(c *websocket.Conn, msg nostr.Envelope) {
	r.Lock()
	defer r.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	send := func(dst *websocket.Conn, values ...any) {
		if err := wsjson.Write(ctx, dst, values); err != nil {
			r.t.Errorf("relay write: %v", err)
		}
	}
	switch m := msg.(type) {
	case *nostr.ReqEnvelope:
		r.subs[c][m.SubscriptionID] = m.Filters
		for _, event := range r.stored {
			if m.Filters.Match(&event) {
				r.replayedStored++
				send(c, "EVENT", m.SubscriptionID, event)
			}
		}
		send(c, "EOSE", m.SubscriptionID)
	case *nostr.CloseEnvelope:
		delete(r.subs[c], string(*m))
	case *nostr.EventEnvelope:
		event := m.Event
		ok, err := event.CheckSignature()
		if err != nil || !ok || !event.CheckID() || event.Kind != contextvm.Ephemeral {
			r.t.Errorf("invalid or non-ephemeral client/server event (kind %d)", event.Kind)
			send(c, "OK", event.ID, false, "invalid")
			return
		}
		toServer := event.Tags.FindWithValue("p", r.pub) != nil
		if toServer {
			r.requests++
			r.observeClientEvent(event)
		} else {
			r.replies++
		}
		send(c, "OK", event.ID, true, "")
		for dst, subscriptions := range r.subs {
			for id, filters := range subscriptions {
				if filters.Match(&event) {
					send(dst, "EVENT", id, event)
					if toServer { // same request arriving via multiple relays
						send(dst, "EVENT", id, event)
					}
				}
			}
		}
	}
}

func (r *testRelay) observeClientEvent(outer nostr.Event) {
	inner, err := contextvm.Open(outer, r.serverSecret)
	if err != nil {
		r.t.Errorf("open test client event: %v", err)
		return
	}
	var request struct {
		Method string `json:"method"`
		Params struct {
			Name      string `json:"name"`
			Arguments struct {
				GroupID string `json:"gid"`
			} `json:"arguments"`
		} `json:"params"`
	}
	if err := json.Unmarshal([]byte(inner.Content), &request); err != nil {
		r.t.Errorf("decode test client event: %v", err)
		return
	}
	if request.Method != "tools/call" {
		return
	}
	switch request.Params.Name {
	case "kp_publish":
		if r.publishCaller == "" {
			r.publishCaller = inner.PubKey
		}
	case "msg_post":
		if request.Params.Arguments.GroupID == "group-alice-bob-carol" && r.messageCaller == "" {
			r.messageCaller = inner.PubKey
		}
	}
}
