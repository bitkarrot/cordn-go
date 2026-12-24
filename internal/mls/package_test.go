package mls

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRustKeyPackageFixtures(t *testing.T) {
	path := filepath.Join("testdata", "key_packages.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fixtures struct {
		Fixtures []struct {
			Name        string `json:"name"`
			BytesHex    string `json:"bytes_hex"`
			LastResort  bool   `json:"expected_is_last_resort"`
			IdentityHex string `json:"expected_identity_hex"`
		} `json:"fixtures"`
	}
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatal(err)
	}
	if len(fixtures.Fixtures) < 2 {
		t.Fatal("expected regular and last-resort fixtures")
	}
	for _, fixture := range fixtures.Fixtures {
		bytes, err := hex.DecodeString(fixture.BytesHex)
		if err != nil {
			t.Fatal(err)
		}
		identity, lastResort, err := Inspect(bytes)
		if err != nil {
			t.Fatalf("%s: %v", fixture.Name, err)
		}
		if lastResort != fixture.LastResort || identity != fixture.IdentityHex {
			t.Errorf("%s: last_resort=%v identity=%s", fixture.Name, lastResort, identity)
		}
	}
}

func TestInspectRejectsTruncationAndTrailingData(t *testing.T) {
	path := filepath.Join("testdata", "key_packages.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fixtures struct {
		Fixtures []struct {
			BytesHex string `json:"bytes_hex"`
		} `json:"fixtures"`
	}
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatal(err)
	}
	valid, _ := hex.DecodeString(fixtures.Fixtures[0].BytesHex)
	for _, size := range []int{0, 1, 2, len(valid) - 1} {
		if _, _, err := Inspect(valid[:size]); err == nil {
			t.Errorf("truncated input of %d bytes accepted", size)
		}
	}
	if _, _, err := Inspect(append(append([]byte(nil), valid...), 0)); err == nil {
		t.Error("trailing byte accepted")
	}
}

func FuzzInspect(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0, 1, 0, 1, 0})

	path := filepath.Join("testdata", "key_packages.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		f.Fatal(err)
	}
	var fixtures struct {
		Fixtures []struct {
			BytesHex string `json:"bytes_hex"`
		} `json:"fixtures"`
	}
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		f.Fatal(err)
	}
	for _, fixture := range fixtures.Fixtures {
		valid, err := hex.DecodeString(fixture.BytesHex)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(valid)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		identity, lastResort, err := Inspect(data)
		if err != nil && (identity != "" || lastResort) {
			t.Fatalf("invalid parse returned partial result: identity=%q last_resort=%t", identity, lastResort)
		}
	})
}
