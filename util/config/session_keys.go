package config

import (
	"encoding/hex"
	"fmt"
	"os"
)

const (
	SessionKeyEnv           = "GOVWA_SESSION_KEY"
	SessionEncryptionKeyEnv = "GOVWA_SESSION_ENCRYPTION_KEY"

	MinSessionKeyLen        = 32
	SessionEncryptionKeyLen = 32
)

// LoadSessionKeys reads the hex-encoded cookie signing and encryption keys
// from the environment. Generate them with `openssl rand -hex 32`.
func LoadSessionKeys() (hashKey, encryptionKey []byte, err error) {
	hashKey, err = decodeKeyEnv(SessionKeyEnv)
	if err != nil {
		return nil, nil, err
	}
	if len(hashKey) < MinSessionKeyLen {
		return nil, nil, fmt.Errorf("%s must decode to at least %d bytes, got %d", SessionKeyEnv, MinSessionKeyLen, len(hashKey))
	}

	encryptionKey, err = decodeKeyEnv(SessionEncryptionKeyEnv)
	if err != nil {
		return nil, nil, err
	}
	if len(encryptionKey) != SessionEncryptionKeyLen {
		return nil, nil, fmt.Errorf("%s must decode to exactly %d bytes, got %d", SessionEncryptionKeyEnv, SessionEncryptionKeyLen, len(encryptionKey))
	}
	return hashKey, encryptionKey, nil
}

func decodeKeyEnv(name string) ([]byte, error) {
	raw := os.Getenv(name)
	if raw == "" {
		return nil, fmt.Errorf("%s is not set; generate one with `openssl rand -hex 32`", name)
	}
	key, err := hex.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%s must be hex-encoded: %v", name, err)
	}
	return key, nil
}
