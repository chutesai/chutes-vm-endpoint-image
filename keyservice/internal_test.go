package keyservice

import (
	"context"
	"io"
	"log"
	"testing"
	"time"
)

// A release waits for a verify-quote slot at most QueueWait, and gives its queue place back.
func TestSlotWaitBounded(t *testing.T) {
	s, err := New(&Config{NonceTTLS: 60}, make([]byte, 64), nil, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	s.queueWait = 50 * time.Millisecond
	for i := 0; i < MaxVerifies; i++ {
		if !s.slot(context.Background()) {
			t.Fatalf("slot %d refused", i)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started := time.Now()
	if s.slot(ctx) {
		t.Fatal("a slot beyond MaxVerifies")
	}
	if waited := time.Since(started); waited > time.Second {
		t.Fatalf("waited %s for a slot (QueueWait %s)", waited, s.queueWait)
	}
	if len(s.admitted) != MaxVerifies {
		t.Fatalf("%d admitted after a refusal, want %d", len(s.admitted), MaxVerifies)
	}
	s.unslot()
	if !s.slot(context.Background()) {
		t.Fatal("a freed slot was not given")
	}
}
