package password

import (
	"crypto/md5"
	"crypto/subtle"
	"encoding/hex"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

const cost = 12

// dummyHash is compared against when a user does not exist so that failed
// lookups take as long as failed password checks.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("govwa-dummy-password"), cost)

func Hash(plain string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(plain), cost)
	if err != nil {
		return "", err
	}
	return string(h), nil
}

// Verify reports whether plain matches stored. needsRehash is true when
// stored is a legacy unsalted MD5 digest or a bcrypt hash below the current
// cost, and the caller should replace it with Hash(plain).
func Verify(stored, plain string) (ok bool, needsRehash bool) {
	if isBcrypt(stored) {
		if bcrypt.CompareHashAndPassword([]byte(stored), []byte(plain)) != nil {
			return false, false
		}
		c, err := bcrypt.Cost([]byte(stored))
		return true, err != nil || c < cost
	}

	CompareDummy(plain) // keep legacy checks as slow as bcrypt ones
	sum := md5.Sum([]byte(plain))
	legacy := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(stored)), []byte(legacy)) == 1 {
		return true, true
	}
	return false, false
}

// CompareDummy spends the same time as a bcrypt comparison without a real hash.
func CompareDummy(plain string) {
	_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(plain))
}

func isBcrypt(stored string) bool {
	return strings.HasPrefix(stored, "$2a$") || strings.HasPrefix(stored, "$2b$") || strings.HasPrefix(stored, "$2y$")
}
