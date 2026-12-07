// Sliding-window IP rate limiter inspired by Cloudflare's counting algorithm:
// https://blog.cloudflare.com/counting-things-a-lot-of-different-things
//
// Each server thread checks a pair of rotating thread-local mitigation maps on the hot path and
// reports requests lock-free via a per-thread SPSC ring buffer to a central limiter thread. When
// an address exceeds the extrapolated sliding-window rate, the central limiter pushes a mitigation
// back through each server thread's lock-free SPSC inbox using at most one coalesced `nbio`
// next-tick per event loop.
//
// Run: odin run core/http/server/examples/rate
//
// Try:
//   for i in $(seq 1 15); do curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8080/; done
package main

import "core:fmt"
import "core:nbio"
import "core:os"
import "core:sync"
import "core:terminal"
import "core:thread"
import "core:time"

import http "core:http/server"

WINDOW         :: 10 * time.Second
MAX_REQUESTS   :: 10
RX_RING_CAP    :: 1024
INBOX_RING_CAP :: 256

// Computed mitigations never exceed 2 * WINDOW from `now`, so rotating every 2 * WINDOW
// guarantees every entry in `prev` has expired before it is cleared.
LIMITS_ROTATE_INTERVAL :: 2 * WINDOW

WAKE_SLEEPING :: sync.Futex(0)
WAKE_PENDING  :: sync.Futex(1)
WAKE_STOP     :: sync.Futex(2)

SPSC_Ring :: struct($T: typeid, $N: int) where N > 0 && (N & (N - 1)) == 0 {
	head: u64, // written by producer, read by consumer
	_pad: [64 - size_of(u64)]u8,
	tail: u64, // written by consumer, read by producer
	buf:  [N]T,
}

spsc_push :: proc(r: ^SPSC_Ring($T, $N), val: T) -> bool {
	head := sync.atomic_load_explicit(&r.head, .Relaxed)
	tail := sync.atomic_load_explicit(&r.tail, .Acquire)
	if head - tail >= u64(N) {
		return false
	}
	r.buf[head & u64(N - 1)] = val
	sync.atomic_store_explicit(&r.head, head + 1, .Release)
	return true
}

spsc_begin_drain :: proc(r: ^SPSC_Ring($T, $N)) -> (tail, head: u64) {
	tail = sync.atomic_load_explicit(&r.tail, .Relaxed)
	head = sync.atomic_load_explicit(&r.head, .Acquire)
	return
}

spsc_end_drain :: proc(r: ^SPSC_Ring($T, $N), new_tail: u64) {
	sync.atomic_store_explicit(&r.tail, new_tail, .Release)
}

spsc_is_empty :: proc(r: ^SPSC_Ring($T, $N)) -> bool {
	tail := sync.atomic_load_explicit(&r.tail, .Relaxed)
	head := sync.atomic_load_explicit(&r.head, .Seq_Cst)
	return tail == head
}

// Canonical 16-byte address key (IPv4 stored as IPv4-mapped IPv6 `::ffff:a.b.c.d`).
Addr_Key :: [16]byte

addr_key :: proc(addr: nbio.Address) -> (key: Addr_Key) {
	switch a in addr {
	case nbio.IP4_Address:
		key[10] = 0xff
		key[11] = 0xff
		key[12] = a[0]
		key[13] = a[1]
		key[14] = a[2]
		key[15] = a[3]
	case nbio.IP6_Address:
		key = transmute(Addr_Key)a
	}
	return
}

// Rotating every `LIMITS_ROTATE_INTERVAL` guarantees every entry in `prev` has expired before it is
// cleared, avoiding linear per-entry expiry scans.
Rotating_Limits :: struct {
	prev:   map[Addr_Key]time.Time,
	curr:   map[Addr_Key]time.Time,
	window: i64,
}

rotating_limits_destroy :: proc(rl: ^Rotating_Limits) {
	delete(rl.prev)
	delete(rl.curr)
	rl^ = {}
}

rotating_limits_rotate :: proc(rl: ^Rotating_Limits, now: time.Time) {
	w := now._nsec / i64(LIMITS_ROTATE_INTERVAL)
	if w == rl.window {
		return
	}
	if w == rl.window + 1 {
		clear(&rl.prev)
		rl.prev, rl.curr = rl.curr, rl.prev
	} else {
		clear(&rl.prev)
		clear(&rl.curr)
	}
	rl.window = w
}

rotating_limits_lookup :: proc(rl: ^Rotating_Limits, addr: Addr_Key, now: time.Time) -> (until: time.Time, ok: bool) {
	rotating_limits_rotate(rl, now)
	if len(rl.curr) > 0 {
		if end, found := rl.curr[addr]; found && end._nsec > now._nsec {
			return end, true
		}
	}
	if len(rl.prev) > 0 {
		if end, found := rl.prev[addr]; found && end._nsec > now._nsec {
			return end, true
		}
	}
	return {}, false
}

rotating_limits_set :: proc(rl: ^Rotating_Limits, addr: Addr_Key, until, now: time.Time) {
	rotating_limits_rotate(rl, now)
	rl.curr[addr] = until
}

Mitigation :: struct {
	addr:  Addr_Key,
	until: time.Time,
}

Thread_Inbox :: struct {
	ring:      SPSC_Ring(Mitigation, INBOX_RING_CAP),
	scheduled: bool, // true while a next_tick op is in-flight for this thread's loop
}

Limiter :: struct {
	server:  ^http.Server,
	thread:  ^thread.Thread,
	wake:    sync.Futex,
	rx:      []SPSC_Ring(Addr_Key, RX_RING_CAP),
	inboxes: []Thread_Inbox,
}

next_thread_idx: int

@(thread_local)
thread_index: int
@(thread_local)
limits: Rotating_Limits

main :: proc() {
	r := http.router_make()
	defer http.router_destroy(r)

	http.route_get(&r, "/", proc(ctx: ^http.Ctx) {
		http.respond_plain(ctx, "Hellope!\n")
	})
	http.route_get(&r, "/hello/:name", proc(ctx: ^http.Ctx) {
		name := http.route_param(ctx, "name")
		http.respond_plain(ctx, fmt.tprintf("Hello, %s!\n", name))
	})

	thread_count := max(1, os.get_processor_core_count())

	limiter: Limiter
	s := http.server_make({
		thread_count         = thread_count,
		handlers             = {http.logged, http.handler(&limiter, limit_middleware), http.router(&r)},
		thread_initializer   = thread_init,
		thread_deinitializer = thread_deinit,
	})

	limiter_start(&limiter, &s, thread_count)
	defer limiter_stop(&limiter)

	terminal.set_termination_handler(proc "contextless" (server: rawptr) -> bool {
		return http.shutdown_async((^http.Server)(server))
	}, rawptr(&s))
	defer terminal.set_termination_handler(nil, nil)

	fmt.printfln("Listening on http://127.0.0.1:8080 (limit: %d req / %v)", MAX_REQUESTS, WINDOW)
	err := http.listen_and_serve(&s)
	fmt.assertf(err == nil, "server error: %v", err)
}

thread_init :: proc() {
	thread_index = sync.atomic_add(&next_thread_idx, 1)
}

thread_deinit :: proc() {
	rotating_limits_destroy(&limits)
}

limit_middleware :: proc(user_data: rawptr, ctx: ^http.Ctx, next: []http.Handler) {
	limiter := (^Limiter)(user_data)
	// WARN: if behind a reverse proxy, reference their docs on how to get the real IP of the request.
	addr := addr_key(http.remote_endpoint(ctx).address)
	now := nbio.now()

	if end, has_limit := rotating_limits_lookup(&limits, addr, now); has_limit {
		retry_after := max(1, (end._nsec - now._nsec + i64(time.Second) - 1) / i64(time.Second))
		ctx.res.status = .Too_Many_Requests
		http.set_header(ctx, .Retry_After, fmt.tprintf("%d", retry_after))
		http.respond_plain(ctx, "Too Many Requests\n")
		return
	}

	// Lock-free report to the central limiter; drop if this thread's ring is full.
	if spsc_push(&limiter.rx[thread_index], addr) {
		if sync.atomic_load_explicit(&limiter.wake, .Seq_Cst) == WAKE_SLEEPING {
			if _, ok := sync.atomic_compare_exchange_strong_explicit(&limiter.wake, WAKE_SLEEPING, WAKE_PENDING, .Seq_Cst, .Relaxed); ok {
				sync.futex_signal(&limiter.wake)
			}
		}
	}

	http.handle(next, ctx)
}

limiter_start :: proc(l: ^Limiter, s: ^http.Server, thread_count: int) {
	l.server  = s
	l.rx      = make([]SPSC_Ring(Addr_Key, RX_RING_CAP), thread_count)
	l.inboxes = make([]Thread_Inbox, thread_count)
	l.thread  = thread.create_and_start_with_poly_data(l, limiter_run)
	assert(l.thread != nil, "failed to start limiter thread")
}

limiter_stop :: proc(l: ^Limiter) {
	sync.atomic_store_explicit(&l.wake, WAKE_STOP, .Seq_Cst)
	sync.futex_signal(&l.wake)
	thread.destroy(l.thread)

	delete(l.rx)
	delete(l.inboxes)
}

limiter_run :: proc(l: ^Limiter) {
	prev_counts: map[Addr_Key]u32
	curr_counts: map[Addr_Key]u32
	defer delete(prev_counts)
	defer delete(curr_counts)

	mitigated: Rotating_Limits
	defer rotating_limits_destroy(&mitigated)

	curr_window := time.now()._nsec / i64(WINDOW)

	for {
		// Transition PENDING -> SLEEPING before draining so pushes after this wake us.
		_, _ = sync.atomic_compare_exchange_strong_explicit(&l.wake, WAKE_PENDING, WAKE_SLEEPING, .Seq_Cst, .Relaxed)

		now := time.now()
		w := now._nsec / i64(WINDOW)
		if w == curr_window + 1 {
			clear(&prev_counts)
			prev_counts, curr_counts = curr_counts, prev_counts
			curr_window = w
		} else if w != curr_window {
			clear(&prev_counts)
			clear(&curr_counts)
			curr_window = w
		}
		prev_weight := 1.0 - f64(now._nsec - curr_window * i64(WINDOW)) / f64(WINDOW)

		drained := false
		for &ring in l.rx {
			tail, head := spsc_begin_drain(&ring)
			if tail == head {
				continue
			}
			drained = true

			for i := tail; i < head; i += 1 {
				addr := ring.buf[i & u64(RX_RING_CAP - 1)]

				curr: u32
				_, c, _, err := map_entry(&curr_counts, addr)
				if err != nil {
					continue
				}

				c^ += 1
				curr = c^

				prev := prev_counts[addr] if len(prev_counts) > 0 else 0

				// Extrapolate the sliding-window request count from the previous and current windows.
				rate := f64(prev) * prev_weight + f64(curr)
				if rate > f64(MAX_REQUESTS) {
					if _, already := rotating_limits_lookup(&mitigated, addr, now); !already {
						until := mitigation_until(curr_window, prev, curr)
						rotating_limits_set(&mitigated, addr, until, now)
						limit(l, addr, until)
					}
				}
			}

			spsc_end_drain(&ring, head)
		}

		if drained {
			continue
		}

		state := sync.atomic_load_explicit(&l.wake, .Seq_Cst)
		if state == WAKE_STOP {
			break
		}
		if state == WAKE_SLEEPING {
			sync.futex_wait(&l.wake, u32(WAKE_SLEEPING))
		}
	}
}

// Solves for the earliest time at which the next request from this address will satisfy
// `extrapolated_rate <= MAX_REQUESTS` (bounded by `<= 2 * WINDOW` from now).
mitigation_until :: proc(curr_window: i64, prev, curr: u32) -> time.Time {
	window_end := (curr_window + 1) * i64(WINDOW)
	if curr < MAX_REQUESTS {
		// Excess comes from `prev`; next request (`curr + 1`) fits before `window_end`.
		remaining := f64(MAX_REQUESTS - 1 - curr) / f64(prev)
		return time.Time{_nsec = window_end - i64(remaining * f64(WINDOW))}
	}
	// `curr` alone fills the current window; wait into the next window until `curr` (the next `prev`)
	// decays enough that 1 new request fits: `curr * (1 - elapsed) + 1 <= MAX_REQUESTS`.
	next_wait := (1.0 - f64(MAX_REQUESTS - 1) / f64(curr)) * f64(WINDOW)
	return time.Time{_nsec = window_end + i64(next_wait)}
}

limit :: proc(l: ^Limiter, addr: Addr_Key, until: time.Time) {
	sync.guard(&l.server.shutdown_mutex)
	if sync.atomic_load(&l.server.shutting_down) {
		return
	}

	for &t, i in l.server.threads {
		if t.event_loop == nil {
			continue
		}

		inbox := &l.inboxes[i]
		if !spsc_push(&inbox.ring, Mitigation{addr = addr, until = until}) {
			continue
		}

		if !sync.atomic_exchange_explicit(&inbox.scheduled, true, .Seq_Cst) {
			op := nbio.prep_next_tick(apply_limits, t.event_loop)
			op.user_data[0] = inbox
			nbio.exec(op, trigger_wake_up = false)
		}
	}

	apply_limits :: proc(op: ^nbio.Operation) {
		inbox := (^Thread_Inbox)(op.user_data[0])
		for {
			tail, head := spsc_begin_drain(&inbox.ring)
			if tail != head {
				now := nbio.now()
				rotating_limits_rotate(&limits, now)
				for i := tail; i < head; i += 1 {
					m := inbox.ring.buf[i & u64(INBOX_RING_CAP - 1)]
					limits.curr[m.addr] = m.until
				}
				spsc_end_drain(&inbox.ring, head)
			}

			sync.atomic_store_explicit(&inbox.scheduled, false, .Seq_Cst)
			// Re-check after clearing `scheduled` to avoid missing an item pushed concurrently.
			if spsc_is_empty(&inbox.ring) {
				break
			}
			if sync.atomic_exchange_explicit(&inbox.scheduled, true, .Seq_Cst) {
				break
			}
		}
	}
}
