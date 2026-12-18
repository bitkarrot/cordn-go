package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/Cordn-msg/cordn-go/storage"
)

type manifest struct {
	KeyPackages []struct {
		StablePubkey     string          `json:"stable_pubkey"`
		Ref              string          `json:"key_package_ref"`
		BytesHex         string          `json:"key_package_bytes_hex"`
		LastResort       int             `json:"is_last_resort"`
		PublishedAt      int64           `json:"published_at"`
		PublicationEvent json.RawMessage `json:"publication_event"`
	} `json:"key_packages"`
	Welcomes []struct {
		TargetPubkey string `json:"target_stable_pubkey"`
		Ref          string `json:"key_package_reference"`
		BytesHex     string `json:"welcome_bytes_hex"`
		CreatedAt    int64  `json:"created_at"`
		JoinAfter    *int64 `json:"join_after_cursor"`
	} `json:"welcomes"`
	JoinRequests []struct {
		GroupID         string `json:"group_id"`
		RequesterPubkey string `json:"requester_stable_pubkey"`
		Ref             string `json:"key_package_ref"`
		CreatedAt       int64  `json:"created_at"`
	} `json:"join_requests"`
	GroupMessages []struct {
		Cursor    int64  `json:"cursor"`
		GroupID   string `json:"group_id"`
		BytesHex  string `json:"opaque_message_hex"`
		CreatedAt int64  `json:"created_at"`
	} `json:"group_messages"`
	Routing []struct {
		GroupID string `json:"group_id"`
		Last    int64  `json:"last_message_cursor"`
	} `json:"group_routing"`
}

type appendedRecord struct {
	GroupID   string `json:"group_id"`
	BytesHex  string `json:"opaque_message_hex"`
	CreatedAt int64  `json:"created_at"`
	Cursor    int64  `json:"cursor"`
}

type appendManifest struct {
	Rust       appendedRecord `json:"rust"`
	TypeScript appendedRecord `json:"typescript"`
}

func main() {
	if len(os.Args) != 3 && len(os.Args) != 4 {
		fatal("usage: <db> <manifest.json> [appends.json]")
	}
	manifestBytes, err := os.ReadFile(os.Args[2])
	if err != nil {
		fatal(err.Error())
	}
	var expected manifest
	if err := json.Unmarshal(manifestBytes, &expected); err != nil {
		fatal(err.Error())
	}
	store, err := storage.Open(os.Args[1], storage.Full)
	if err != nil {
		fatal(err.Error())
	}
	defer store.Close()

	packages, err := store.ListAllKeyPackages(nil)
	if err != nil || len(packages) != len(expected.KeyPackages) {
		fatal(fmt.Sprintf("key package count=%d err=%v", len(packages), err))
	}
	for _, ref := range expected.KeyPackages {
		actual, err := store.GetKeyPackage(ref.Ref)
		if err != nil || actual == nil {
			fatal(fmt.Sprintf("get key package %s: %v", ref.Ref, err))
		}
		expectedBytes, err := hex.DecodeString(ref.BytesHex)
		if err != nil {
			fatal(err.Error())
		}
		var gotEvent, wantEvent any
		if err := json.Unmarshal(actual.PublicationEvent, &gotEvent); err != nil {
			fatal(err.Error())
		}
		if err := json.Unmarshal(ref.PublicationEvent, &wantEvent); err != nil {
			fatal(err.Error())
		}
		if actual.StablePubkey != ref.StablePubkey || actual.Ref != ref.Ref ||
			string(actual.Bytes) != string(expectedBytes) ||
			actual.LastResort != (ref.LastResort != 0) ||
			actual.PublishedAt != ref.PublishedAt || !equalJSON(gotEvent, wantEvent) {
			fatal("key package mismatch: " + ref.Ref)
		}
	}
	for _, ref := range expected.Welcomes {
		records, err := store.FetchWelcomes(ref.TargetPubkey, nil)
		if err != nil {
			fatal(err.Error())
		}
		wantBytes, err := hex.DecodeString(ref.BytesHex)
		if err != nil {
			fatal(err.Error())
		}
		found := false
		for _, actual := range records {
			if actual.KeyPackageRef == ref.Ref && actual.CreatedAt == ref.CreatedAt &&
				string(actual.Bytes) == string(wantBytes) &&
				equalJSON(actual.JoinAfterCursor, ref.JoinAfter) {
				found = true
				break
			}
		}
		if !found {
			fatal("welcome mismatch: " + ref.Ref)
		}
	}
	for _, ref := range expected.JoinRequests {
		records, err := store.FetchJoinRequests(ref.GroupID, nil)
		if err != nil {
			fatal(err.Error())
		}
		found := false
		for _, actual := range records {
			if actual.RequesterPubkey == ref.RequesterPubkey &&
				actual.KeyPackageRef == ref.Ref && actual.CreatedAt == ref.CreatedAt {
				found = true
				break
			}
		}
		if !found {
			fatal("join request mismatch: " + ref.GroupID)
		}
	}
	for _, ref := range expected.GroupMessages {
		records, err := store.FetchGroupMessages(ref.GroupID, ref.Cursor-1)
		if err != nil || len(records) == 0 {
			fatal(fmt.Sprintf("fetch message %s/%d: %v", ref.GroupID, ref.Cursor, err))
		}
		actual := records[0]
		wantBytes, err := hex.DecodeString(ref.BytesHex)
		if err != nil {
			fatal(err.Error())
		}
		if actual.Cursor != ref.Cursor || actual.GroupID != ref.GroupID ||
			string(actual.Bytes) != string(wantBytes) || actual.CreatedAt != ref.CreatedAt {
			fatal(fmt.Sprintf("message mismatch %s/%d", ref.GroupID, ref.Cursor))
		}
	}
	for _, ref := range expected.Routing {
		cursor, err := store.LastGroupCursor(ref.GroupID)
		if err != nil || cursor != ref.Last {
			fatal(fmt.Sprintf("routing mismatch %s: cursor=%d err=%v", ref.GroupID, cursor, err))
		}
	}
	if len(os.Args) == 4 {
		appendsBytes, err := os.ReadFile(os.Args[3])
		if err != nil {
			fatal(err.Error())
		}
		var appends appendManifest
		if err := json.Unmarshal(appendsBytes, &appends); err != nil {
			fatal(err.Error())
		}
		verifyAppend(store, appends.Rust)
		verifyAppend(store, appends.TypeScript)
		fmt.Println("Go SQLite storage read Go/Rust/TypeScript records.")
		return
	}
	fmt.Println("Go SQLite storage read every Rust-written record.")
}

func verifyAppend(store *storage.SQLite, expected appendedRecord) {
	records, err := store.FetchGroupMessages(expected.GroupID, 0)
	if err != nil || len(records) != 1 {
		fatal(fmt.Sprintf("appended message count %s: count=%d err=%v", expected.GroupID, len(records), err))
	}
	wantBytes, err := hex.DecodeString(expected.BytesHex)
	if err != nil {
		fatal(err.Error())
	}
	if records[0].Cursor != expected.Cursor || records[0].CreatedAt != expected.CreatedAt ||
		string(records[0].Bytes) != string(wantBytes) {
		fatal("appended message mismatch: " + expected.GroupID)
	}
	routing, err := store.LastGroupCursor(expected.GroupID)
	if err != nil || routing != expected.Cursor {
		fatal(fmt.Sprintf("appended routing mismatch %s: cursor=%d err=%v", expected.GroupID, routing, err))
	}
}

func equalJSON(left, right any) bool {
	leftBytes, leftErr := json.Marshal(left)
	rightBytes, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && string(leftBytes) == string(rightBytes)
}

func fatal(message string) {
	fmt.Fprintln(os.Stderr, message)
	os.Exit(1)
}
