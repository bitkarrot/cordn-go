package contextvm

import (
	"testing"

	"github.com/nbd-wtf/go-nostr"
)

func signedRPC(t *testing.T, secret, recipient, content string) nostr.Event {
	t.Helper()
	event := nostr.Event{
		Kind: RPC, CreatedAt: nostr.Now(), Content: content,
		Tags: nostr.Tags{{"p", recipient}},
	}
	if err := event.Sign(secret); err != nil {
		t.Fatal(err)
	}
	return event
}

func TestWrapOpenRoundTrip(t *testing.T) {
	serverSecret := nostr.GeneratePrivateKey()
	serverPub, err := nostr.GetPublicKey(serverSecret)
	if err != nil {
		t.Fatal(err)
	}
	callerSecret := nostr.GeneratePrivateKey()
	callerPub, err := nostr.GetPublicKey(callerSecret)
	if err != nil {
		t.Fatal(err)
	}
	inner := signedRPC(t, callerSecret, serverPub, `{"jsonrpc":"2.0","id":1}`)
	wrapped, err := Wrap(inner, serverPub, Ephemeral)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := Open(wrapped, serverSecret)
	if err != nil {
		t.Fatal(err)
	}
	if opened.ID != inner.ID || opened.PubKey != callerPub || opened.Content != inner.Content {
		t.Fatal("round trip changed the signed inner event")
	}
}

func TestOpenRejectsWrongRecipientAndPlaintext(t *testing.T) {
	serverSecret := nostr.GeneratePrivateKey()
	serverPub, err := nostr.GetPublicKey(serverSecret)
	if err != nil {
		t.Fatal(err)
	}
	callerSecret := nostr.GeneratePrivateKey()
	inner := signedRPC(t, callerSecret, serverPub, `{}`)
	if _, err := Open(inner, serverSecret); err == nil {
		t.Fatal("plaintext RPC accepted as a gift wrap")
	}
	wrapped, err := Wrap(inner, serverPub, Ephemeral)
	if err != nil {
		t.Fatal(err)
	}
	wrapped.Tags = nostr.Tags{{"p", nostr.GeneratePrivateKey()}}
	if _, err := Open(wrapped, serverSecret); err == nil {
		t.Fatal("outer wrap for another recipient accepted")
	}
}

func TestOpenRejectsTamperedInnerEvent(t *testing.T) {
	serverSecret := nostr.GeneratePrivateKey()
	serverPub, err := nostr.GetPublicKey(serverSecret)
	if err != nil {
		t.Fatal(err)
	}
	callerSecret := nostr.GeneratePrivateKey()
	inner := signedRPC(t, callerSecret, serverPub, `{"method":"tools/call"}`)
	inner.Content = `{"method":"admin"}`
	if _, err := Wrap(inner, serverPub, Ephemeral); err == nil {
		t.Fatal("tampered inner event wrapped")
	}
}
