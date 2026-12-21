package session

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/govwa/util/config"
)

func TestMustInitStoreExitsWithoutKey(t *testing.T) {
	if os.Getenv("GOVWA_TEST_MUST_INIT") == "1" {
		MustInitStore()
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestMustInitStoreExitsWithoutKey$")
	cmd.Env = append(os.Environ(),
		"GOVWA_TEST_MUST_INIT=1",
		config.SessionKeyEnv+"=",
		config.SessionEncryptionKeyEnv+"=",
	)
	out, err := cmd.CombinedOutput()
	if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.Success() {
		t.Fatalf("process did not exit with an error: err=%v output=%s", err, out)
	}
	if !strings.Contains(string(out), "refusing to start") {
		t.Fatalf("unexpected output: %s", out)
	}
}
