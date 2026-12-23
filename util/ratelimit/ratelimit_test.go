package ratelimit

import (
	"testing"
	"time"
)

func TestAllow(t *testing.T) {
	l := New(3, 50*time.Millisecond)
	for i := 0; i < 3; i++ {
		if !l.Allow("a") {
			t.Fatalf("attempt %d denied", i+1)
		}
	}
	if l.Allow("a") {
		t.Fatal("attempt over limit allowed")
	}
	if !l.Allow("b") {
		t.Fatal("other key denied")
	}
	time.Sleep(60 * time.Millisecond)
	if !l.Allow("a") {
		t.Fatal("denied after window reset")
	}
}
