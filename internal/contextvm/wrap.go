// Package contextvm implements the signed event envelopes used by ContextVM.
package contextvm

import (
	"encoding/json"
	"errors"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip44"
)

const (
	RPC       = 25910
	Stored    = 1059
	Ephemeral = 21059
)

var ErrInvalidEnvelope = errors.New("invalid ContextVM envelope")

var errInvalid = ErrInvalidEnvelope

func verified(e nostr.Event, recipient string) bool {
	if e.Tags.FindWithValue("p", recipient) == nil || !e.CheckID() {
		return false
	}
	ok, err := e.CheckSignature()
	return err == nil && ok
}

// Open authenticates both layers. Only the inner signer identifies the caller.
func Open(outer nostr.Event, secret string) (nostr.Event, error) {
	var event nostr.Event
	pub, err := nostr.GetPublicKey(secret)
	if err != nil || (outer.Kind != Stored && outer.Kind != Ephemeral) || !verified(outer, pub) {
		return event, errInvalid
	}
	key, err := nip44.GenerateConversationKey(outer.PubKey, secret)
	if err != nil {
		return event, errInvalid
	}
	plaintext, err := nip44.Decrypt(outer.Content, key)
	if err != nil || json.Unmarshal([]byte(plaintext), &event) != nil ||
		event.Kind != RPC || !verified(event, pub) {
		return nostr.Event{}, errInvalid
	}
	return event, nil
}

// Wrap encrypts a signed RPC event directly, without an intermediate seal.
func Wrap(event nostr.Event, recipient string, kind int) (nostr.Event, error) {
	if (kind != Stored && kind != Ephemeral) || event.Kind != RPC || !verified(event, recipient) {
		return nostr.Event{}, errInvalid
	}
	secret := nostr.GeneratePrivateKey()
	key, err := nip44.GenerateConversationKey(recipient, secret)
	if err != nil {
		return nostr.Event{}, err
	}
	raw, err := json.Marshal(event)
	if err != nil {
		return nostr.Event{}, err
	}
	content, err := nip44.Encrypt(string(raw), key)
	if err != nil {
		return nostr.Event{}, err
	}
	outer := nostr.Event{
		Kind: kind, CreatedAt: nostr.Now(), Content: content,
		Tags: nostr.Tags{{"p", recipient}},
	}
	err = outer.Sign(secret)
	return outer, err
}
