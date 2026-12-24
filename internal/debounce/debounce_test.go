package debounce

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunLoopFiresMultipleSequentialTimes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	trigger := make(chan string, 16)
	got := make(chan int32, 16)
	var count atomic.Int32

	go RunLoop(ctx, 40*time.Millisecond, trigger, func(context.Context) {
		got <- count.Add(1)
	})

	// Three sequential triggers, each well after the previous run completed.
	// Regression test: second trigger must not be lost after tc was set to nil.
	for i := int32(1); i <= 3; i++ {
		trigger <- "event"
		select {
		case n := <-got:
			if n != i {
				t.Fatalf("expected invocation %d, got %d", i, n)
			}
		case <-time.After(1 * time.Second):
			t.Fatalf("invocation %d never ran (debounce loop stuck)", i)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRunLoopCoalescesBursts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	trigger := make(chan string, 32)
	var calls atomic.Int32
	doneRun := make(chan struct{}, 8)

	go RunLoop(ctx, 80*time.Millisecond, trigger, func(context.Context) {
		calls.Add(1)
		doneRun <- struct{}{}
	})

	for i := 0; i < 12; i++ {
		trigger <- "burst"
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-doneRun:
	case <-time.After(1 * time.Second):
		t.Fatal("burst did not trigger run")
	}
	time.Sleep(150 * time.Millisecond)
	if n := calls.Load(); n != 1 {
		t.Fatalf("expected burst coalesced into 1 call, got %d", n)
	}
}

func TestRunLoopStopsOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	trigger := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		RunLoop(ctx, 30*time.Millisecond, trigger, func(context.Context) {})
		close(done)
	}()
	trigger <- "x"
	time.Sleep(60 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("RunLoop did not exit after context cancel")
	}
}
