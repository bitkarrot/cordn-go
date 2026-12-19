package server

import (
	"encoding/json"
	"testing"

	"github.com/nbd-wtf/go-nostr"
)

func TestBuildAnnouncements(t *testing.T) {
	privateKey := nostr.GeneratePrivateKey()
	publicKey, err := nostr.GetPublicKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}

	opts := AnnouncementOptions{
		ServerInfo: ServerInfo{
			Name:         "test-coordinator",
			Title:        "ContextVM MLS Coordinator",
			Version:      "1.0.0",
			Instructions: "Delivery coordinator for MLS groups",
			Website:      "https://example.com",
		},
		Capabilities: ContextVMCapabilities{
			OpenStream:        true,
			OversizedTransfer: true,
		},
		RelayURLs: []string{"wss://relay.example.com"},
	}

	events, err := BuildAnnouncements(opts, ToolDefinitions(), privateKey)
	if err != nil {
		t.Fatalf("BuildAnnouncements error: %v", err)
	}

	if len(events) != 4 {
		t.Fatalf("expected 4 announcement events, got %d", len(events))
	}

	// 1. Kind 11316 Server Announcement
	ann := events[0]
	if ann.Kind != KindServerAnnouncement {
		t.Errorf("announcement kind = %d, want %d", ann.Kind, KindServerAnnouncement)
	}
	if ann.PubKey != publicKey {
		t.Errorf("announcement pubkey = %s, want %s", ann.PubKey, publicKey)
	}
	if ok, err := ann.CheckSignature(); !ok || err != nil {
		t.Errorf("announcement signature verification failed: %v", err)
	}
	var annContent map[string]any
	if err := json.Unmarshal([]byte(ann.Content), &annContent); err != nil {
		t.Errorf("invalid announcement JSON: %v", err)
	}
	if annContent["protocolVersion"] != mcpProtocolVersion {
		t.Errorf("protocolVersion = %v, want %s", annContent["protocolVersion"], mcpProtocolVersion)
	}
	hasTag := func(e nostr.Event, name string) bool {
		for _, tag := range e.Tags {
			if len(tag) > 0 && tag[0] == name {
				return true
			}
		}
		return false
	}
	for _, expectedTag := range []string{"name", "about", "website", "support_encryption", "support_encryption_ephemeral", "support_open_stream", "support_oversized_transfer"} {
		if !hasTag(ann, expectedTag) {
			t.Errorf("announcement missing expected tag: %s", expectedTag)
		}
	}

	// 2. Kind 11317 Tools List
	toolsEv := events[1]
	if toolsEv.Kind != KindToolsList {
		t.Errorf("tools kind = %d, want %d", toolsEv.Kind, KindToolsList)
	}
	var toolsContent map[string]any
	if err := json.Unmarshal([]byte(toolsEv.Content), &toolsContent); err != nil {
		t.Errorf("invalid tools JSON: %v", err)
	}
	toolsArr, ok := toolsContent["tools"].([]any)
	if !ok || len(toolsArr) == 0 {
		t.Errorf("expected non-empty tools list, got %v", toolsContent)
	}

	// 3. Kind 10002 Relay List
	relayEv := events[2]
	if relayEv.Kind != KindRelayList {
		t.Errorf("relay list kind = %d, want %d", relayEv.Kind, KindRelayList)
	}
	if !hasTag(relayEv, "r") {
		t.Errorf("relay list missing 'r' tag")
	}

	// 4. Kind 31990 App Handler
	appEv := events[3]
	if appEv.Kind != KindAppHandler {
		t.Errorf("app handler kind = %d, want %d", appEv.Kind, KindAppHandler)
	}
	if !hasTag(appEv, "d") || !hasTag(appEv, "k") {
		t.Errorf("app handler missing 'd' or 'k' tag")
	}

	// 5. Deletion Event
	del, err := BuildDeletion([]string{ann.ID, toolsEv.ID}, "server shutdown", privateKey)
	if err != nil {
		t.Fatalf("BuildDeletion error: %v", err)
	}
	if del.Kind != KindDeletion {
		t.Errorf("deletion kind = %d, want %d", del.Kind, KindDeletion)
	}
	if len(del.Tags) != 2 {
		t.Errorf("deletion tags len = %d, want 2", len(del.Tags))
	}
}
