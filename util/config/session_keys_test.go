package config

import (
	"strings"
	"testing"
)

const (
	validKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
)

func TestLoadSessionKeys(t *testing.T) {
	cases := []struct {
		name    string
		hashKey string
		encKey  string
		wantErr string
	}{
		{"missing hash key", "", validKey, SessionKeyEnv + " is not set"},
		{"short hash key", "4730567734343434", validKey, "at least 32 bytes"},
		{"old committed key", "G0Vw444", validKey, "hex-encoded"},
		{"missing encryption key", validKey, "", SessionEncryptionKeyEnv + " is not set"},
		{"short encryption key", validKey, validKey[:32], "exactly 32 bytes"},
		{"valid", validKey + "ff", validKey, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(SessionKeyEnv, tc.hashKey)
			t.Setenv(SessionEncryptionKeyEnv, tc.encKey)

			hashKey, encKey, err := LoadSessionKeys()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(hashKey) != 33 || len(encKey) != 32 {
				t.Fatalf("got key lengths %d/%d", len(hashKey), len(encKey))
			}
		})
	}
}
