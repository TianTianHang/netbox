// Package debounce provides a cancellation-aware debounce loop used by netboxd
// to coalesce Netlink/VPN reconcile triggers.
package debounce

import (
	"context"
	"time"
)

// RunLoop waits for values on trigger and invokes run(ctx) after `wait` of quiet.
// Multiple trigger signals arriving within `wait` are coalesced into one invocation.
// run is never called concurrently by this loop and is skipped if ctx is cancelled.
//
// Timer channel handling is subtle in Go (and differs for go.mod <=1.22 semantics):
// after a timer fires, its channel is empty and t.Stop() returns false. We always
// drain non-blockingly before Reset and ALWAYS re-assign tc = t.C on every trigger;
// otherwise a stale nil tc disables the timer case permanently.
func RunLoop(ctx context.Context, wait time.Duration, trigger <-chan string, run func(context.Context)) {
	if wait <= 0 {
		wait = 500 * time.Millisecond
	}
	var t *time.Timer
	var tc <-chan time.Time

	stopDrain := func() {
		if t == nil {
			return
		}
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
	}
	defer stopDrain()

	for {
		select {
		case <-ctx.Done():
			return
		case <-trigger:
			stopDrain()
			if t == nil {
				t = time.NewTimer(wait)
			} else {
				t.Reset(wait)
			}
			tc = t.C
		case <-tc:
			tc = nil
			if ctx.Err() != nil {
				return
			}
			cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
			run(cctx)
			cancel()
		}
	}
}
