#+vet explicit-allocators
#+build !js
package nbio_tls

import "base:runtime"

import "core:nbio"
import "core:time"

// Reusable async buffered transport for sans-I/O TLS engines (`core_tls`, `schannel`,
// or external custom backends such as BearSSL / WolfSSL / mbedTLS).
//
// `Buffered_Conn` owns all `nbio` socket I/O, buffer management, full-duplex RX/TX
// scheduling, non-reentrant callback deferral, cancellation, timeout handling,
// renegotiation coordination, and graceful close — with no inner engine vtable.
//
// Backends embed `using transport: Buffered_Conn` (or hold a `Buffered_Conn`), call
// `buffered_start_*` from their `Provider_VTable`, and handle the returned
// `Buffered_Actions` by running their concrete engine step between `buffered_prep_*`
// and `buffered_after_*`.

_BUFFERED_INIT_BUF_CAP :: 32 * 1024
_BUFFERED_MAX_BUF_CAP  :: 256 * 1024

Buffered_IO_Callback :: #type proc(op: ^nbio.Operation, t: ^Buffered_Conn)

Buffered_Action :: enum u8 {
	Handshake,
	TX,
	RX,
	Flush_Ctrl,
}
Buffered_Actions :: bit_set[Buffered_Action; u8]

Buffered_Handshake_Status :: enum u8 {
	Ok,
	Want_Read,
	Want_Write,
	Error,
}

Buffered_Decrypt_Status :: enum u8 {
	Ok,
	Want_Read,
	Renegotiate,
	Close_Notify,
	Error,
}

_Buffered_Flag :: enum u8 {
	Handshaked,   // Set once initial handshake succeeds; persists until destroy (for `alpn_protocol`).
	Destroyed,    // `connection_destroy` called; free state once `pending_io == 0`.
	RX_EOF,       // Authenticated TLS `close_notify` received.
	TX_Corrupted, // Mid-record TX error/timeout/cancel; TX stream unusable.
	Fatal,        // Unrecoverable TLS protocol or OOM error.
}
_Buffered_Flags :: bit_set[_Buffered_Flag; u8]

_TX_Kind :: enum u8 {
	None,
	Handshake_Continue, // Handshake / renegotiation flight; step handshake again when sent.
	Handshake_Finish,   // Final handshake / renegotiation flight; succeed when sent.
	Handshake_Alert,    // Fatal handshake alert; fail with `hs_alert_err` when sent.
	Control,            // Out-of-band TX control record (e.g. KeyUpdate or fatal RX alert).
	Data,               // Application data record (`tx_plain_len` plaintext bytes).
	Close_Notify,       // Graceful shutdown alert; close socket & finish `close_op` when sent.
}

Buffered_Conn :: struct {
	conn:          ^Connection,
	socket:        nbio.TCP_Socket,

	on_send:       Buffered_IO_Callback,
	on_recv:       Buffered_IO_Callback,
	on_defer:      Buffered_IO_Callback,

	phase:         _Conn_Phase,
	flags:         _Buffered_Flags,
	pending_io:    int, // Active `nbio` ops + pinned callback frame; frees when `.Destroyed in flags && pending_io == 0`.

	rx_op:         ^nbio.Operation, // In-flight `nbio.recv` into tail of `incoming`.
	tx_op:         ^nbio.Operation, // In-flight `nbio.send` of `outgoing`.
	tx_kind:       _TX_Kind,
	tx_plain_len:  int,
	defer_op:      ^nbio.Operation,

	hs:            _Callback_Slot,
	close_op:      _Callback_Slot,

	rx:            _IO_Slot,
	rx_buf:        []byte,

	tx:            _IO_Slot,
	tx_bufs:       _Buf_List,
	tx_buf_idx:    int,

	incoming:      [dynamic]byte, // `incoming.allocator` also retains `conn.allocator` after `destroy(conn)`.
	decrypted:     [dynamic]byte,
	decrypted_off: int,
	outgoing:      [dynamic]byte,
}

buffered_init :: proc(
	t:        ^Buffered_Conn,
	conn:     ^Connection,
	on_send:  Buffered_IO_Callback,
	on_recv:  Buffered_IO_Callback,
	on_defer: Buffered_IO_Callback,
) {
	t.conn                = conn
	t.socket              = conn.socket
	t.on_send             = on_send
	t.on_recv             = on_recv
	t.on_defer            = on_defer
	t.incoming.allocator  = conn.allocator
	t.decrypted.allocator = conn.allocator
	t.outgoing.allocator  = conn.allocator
	conn.handle           = t
}

buffered_allocator :: proc(t: ^Buffered_Conn) -> runtime.Allocator {
	return t.incoming.allocator
}

buffered_is_handshaked :: proc(t: ^Buffered_Conn) -> bool {
	return .Handshaked in t.flags
}

// Decrements `pending_io`. When the connection has been destroyed and all in-flight
// `nbio` operations have drained, releases `Buffered_Conn`'s internal buffers and returns
// `true` so the caller can destroy and free its owning connection struct.
buffered_unpin :: proc(t: ^Buffered_Conn) -> (should_free: bool) {
	t.pending_io -= 1
	if (.Destroyed in t.flags) && t.pending_io == 0 {
		alloc := t.incoming.allocator
		_buf_list_destroy(&t.tx_bufs, alloc)
		delete(t.incoming)
		delete(t.decrypted)
		delete(t.outgoing)
		return true
	}
	return false
}

_buffered_close_socket :: proc(t: ^Buffered_Conn) {
	if t.socket != {} {
		_close_socket(t.socket)
		t.socket = {}
	}
	if t.conn != nil {
		t.conn.socket = {}
	}
}

// Begins connection teardown. Returns `(t, true)` when the caller should immediately
// destroy and free the owning connection struct; otherwise it will be signaled via
// `buffered_unpin` once in-flight `nbio` callbacks drain.
buffered_destroy :: proc(conn: ^Connection) -> (t: ^Buffered_Conn, should_free: bool) {
	if conn.handle == nil { return nil, false }
	t = (^Buffered_Conn)(conn.handle)
	t.conn = conn
	conn.handle = nil
	t.flags += {.Destroyed}

	if t.defer_op != nil { nbio.remove(t.defer_op); t.defer_op = nil }
	if t.rx_op != nil    { nbio.cancel(t.rx_op) }
	if t.tx_op != nil    { nbio.cancel(t.tx_op) }

	_buffered_close_socket(t)
	t.conn = nil
	t.hs, t.close_op, t.rx, t.tx = {}, {}, {}, {}
	_buf_list_destroy(&t.tx_bufs, t.incoming.allocator)

	t.pending_io += 1
	return t, buffered_unpin(t)
}

// --- Non-reentrant completion & socket I/O helpers ---

_buffered_arm_defer :: proc(t: ^Buffered_Conn) {
	if t.defer_op == nil && (.Destroyed not_in t.flags) {
		t.defer_op = nbio.next_tick_poly(t, t.on_defer)
	}
}

_buffered_finish_cb :: proc(t: ^Buffered_Conn, slot: ^_Callback_Slot, err: Error, defer_cb: bool) {
	if defer_cb {
		if slot.cb == nil { slot^ = {}; return }
		slot.state = .Done
		slot.err   = err
		_buffered_arm_defer(t)
		return
	}
	cb, ud := slot.cb, slot.ud
	slot^ = {}
	if cb != nil && (.Destroyed not_in t.flags) { cb(t.conn, err, ud) }
}

_buffered_finish_io :: proc(t: ^Buffered_Conn, slot: ^_IO_Slot, is_tx: bool, n: int, err: Error, defer_cb: bool) {
	if is_tx {
		_buf_list_destroy(&t.tx_bufs, t.incoming.allocator)
		t.tx_buf_idx = 0
	}
	if defer_cb {
		if slot.cb == nil { slot^ = {}; return }
		slot.state = .Done
		slot.n     = n
		slot.err   = err
		_buffered_arm_defer(t)
		return
	}
	cb, ud := slot.cb, slot.ud
	slot^ = {}
	if cb != nil && (.Destroyed not_in t.flags) { cb(t.conn, n, err, ud) }
}

_buffered_finish_close :: proc(t: ^Buffered_Conn, err: Error, defer_cb: bool) {
	_buffered_close_socket(t)
	t.phase = .Closed
	_buffered_finish_cb(t, &t.close_op, err, defer_cb)
}

_buffered_finish_handshake :: proc(t: ^Buffered_Conn, err: Error, defer_cb: bool) -> (actions: Buffered_Actions) {
	is_reneg := t.phase == .Renegotiating

	if is_reneg {
		t.phase = .Open
		if err != nil {
			t.flags += {.Fatal, .TX_Corrupted}
			if t.rx.state == .Active {
				_buffered_finish_io(t, &t.rx, false, 0, err, defer_cb)
			}
			if (.Destroyed not_in t.flags) && t.tx.state == .Active {
				_buffered_finish_io(t, &t.tx, true, t.tx.n, err, defer_cb)
			}
			return {}
		}
		if t.rx.state == .Active { actions += {.RX} }
		if t.tx.state == .Active { actions += {.TX} }
		return actions
	}

	if err == nil {
		t.phase  = .Open
		t.flags += {.Handshaked}
	} else {
		t.flags += {.Fatal}
	}
	_buffered_finish_cb(t, &t.hs, err, defer_cb)
	return {}
}

// Delivers all deferred `.Done` callbacks. Returns `true` if the connection was destroyed
// and all in-flight operations have drained (caller should free the owning struct).
buffered_on_defer :: proc(_: ^nbio.Operation, t: ^Buffered_Conn) -> (should_free: bool) {
	t.defer_op = nil
	if .Destroyed in t.flags { return false }

	t.pending_io += 1
	// Fire canceled/completed ops before `close_op` so a `close` callback that calls
	// `destroy(conn)` does not suppress already-completed `hs`/`rx`/`tx` notifications.
	if t.hs.state == .Done                                          { _buffered_finish_cb(t, &t.hs, t.hs.err, false) }
	if (.Destroyed not_in t.flags) && t.rx.state       == .Done { _buffered_finish_io(t, &t.rx, false, t.rx.n, t.rx.err, false) }
	if (.Destroyed not_in t.flags) && t.tx.state       == .Done { _buffered_finish_io(t, &t.tx, true, t.tx.n, t.tx.err, false) }
	if (.Destroyed not_in t.flags) && t.close_op.state == .Done { _buffered_finish_cb(t, &t.close_op, t.close_op.err, false) }
	return buffered_unpin(t)
}

_buffered_consume_incoming :: proc(incoming: ^[dynamic]byte, consumed: int) {
	if consumed <= 0 { return }
	if consumed >= len(incoming^) {
		clear(incoming)
		return
	}
	rem := len(incoming^) - consumed
	copy(incoming[:rem], incoming[consumed:])
	resize(incoming, rem)
}

_buffered_submit_send :: proc(t: ^Buffered_Conn, kind: _TX_Kind, wire_len, plain_len: int, timeout: time.Duration) {
	assert(t.tx_op == nil)
	resize(&t.outgoing, wire_len)
	t.tx_kind      = kind
	t.tx_plain_len = plain_len
	t.pending_io  += 1
	bufs := [1][]byte{t.outgoing[:wire_len]}
	t.tx_op = nbio.send_poly(t.socket, bufs[:], t, t.on_send, all = true, timeout = timeout)
}

_buffered_submit_recv :: proc(t: ^Buffered_Conn, timeout: time.Duration, is_hs: bool) -> Error {
	assert(t.rx_op == nil)
	old_len := len(t.incoming)
	if old_len >= _BUFFERED_MAX_BUF_CAP {
		return is_hs ? TLS_Error.Handshake_Failed : TLS_Error.Alert_Fatal
	}

	target_cap := min(_BUFFERED_MAX_BUF_CAP, max(cap(t.incoming), max(_BUFFERED_INIT_BUF_CAP, old_len + 16 * 1024)))
	if target_cap > cap(t.incoming) { reserve(&t.incoming, target_cap) or_return }
	read_end := min(_BUFFERED_MAX_BUF_CAP, cap(t.incoming))
	non_zero_resize(&t.incoming, read_end) or_return

	t.pending_io += 1
	bufs := [1][]byte{t.incoming[old_len:read_end]}
	t.rx_op = nbio.recv_poly(t.socket, bufs[:], t, t.on_recv, all = false, timeout = timeout)
	return nil
}

// Returns true if an out-of-band TX control record (e.g. TLS 1.3 KeyUpdate or fatal RX
// alert) can be sent right now.
buffered_can_flush_ctrl :: proc(t: ^Buffered_Conn) -> bool {
	return (.Destroyed not_in t.flags) && t.tx_op == nil && t.phase != .Closing && t.phase != .Closed && (.TX_Corrupted not_in t.flags)
}

buffered_submit_ctrl :: proc(t: ^Buffered_Conn, wire_len: int, timeout: time.Duration) {
	if wire_len > 0 && buffered_can_flush_ctrl(t) {
		_buffered_submit_send(t, .Control, wire_len, 0, timeout)
	}
}

// --- Handshake & renegotiation ---

buffered_start_handshake :: proc(conn: ^Connection, cb: Callback, user_data: rawptr, timeout: time.Duration) -> (t: ^Buffered_Conn, ready: bool) {
	if conn.handle == nil { if cb != nil { cb(conn, TLS_Error.Closed, user_data) }; return nil, false }
	t = (^Buffered_Conn)(conn.handle)
	assert(t.phase == .Init && t.hs.state == .Idle, "concurrent or duplicate handshake on same TLS connection")

	t.conn = conn
	t.hs   = {state = .Active, deadline = _deadline(timeout), cb = cb, ud = user_data}
	if t.socket == {} {
		_buffered_finish_handshake(t, TLS_Error.Closed, true)
		return t, false
	}
	t.phase = .Handshaking
	return t, true
}

buffered_prep_handshake :: proc(t: ^Buffered_Conn, defer_cb: bool) -> (incoming: []byte, outgoing: ^[dynamic]byte, is_reneg: bool, rem: time.Duration, ok: bool) {
	if (.Destroyed in t.flags) || (t.phase != .Handshaking && t.phase != .Renegotiating) { return }
	if t.rx_op != nil || t.tx_op != nil { return }

	is_reneg = t.phase == .Renegotiating
	if !is_reneg && t.hs.state != .Active { return }
	if is_reneg && ((.TX_Corrupted in t.flags) || (.Fatal in t.flags)) {
		_buffered_finish_handshake(t, TLS_Error.Closed, defer_cb)
		return
	}

	deadline := is_reneg ? t.rx.deadline : t.hs.deadline
	expired: bool
	rem, expired = _remaining_timeout(deadline)
	if expired {
		_buffered_finish_handshake(t, is_reneg ? TLS_Error.Timeout : TLS_Error.Handshake_Timeout, defer_cb)
		return
	}
	return t.incoming[:], &t.outgoing, is_reneg, rem, true
}

buffered_after_handshake :: proc(
	t:        ^Buffered_Conn,
	status:   Buffered_Handshake_Status,
	consumed: int,
	produced: int,
	herr:     Error,
	rem:      time.Duration,
	defer_cb: bool,
) -> Buffered_Actions {
	is_reneg := t.phase == .Renegotiating
	_buffered_consume_incoming(&t.incoming, consumed)

	switch status {
	case .Ok:
		if produced > 0 {
			_buffered_submit_send(t, .Handshake_Finish, produced, 0, rem)
			return {}
		}
		return _buffered_finish_handshake(t, nil, defer_cb)

	case .Want_Write:
		_buffered_submit_send(t, .Handshake_Continue, produced, 0, rem)
		return {}

	case .Want_Read:
		if rerr := _buffered_submit_recv(t, rem, !is_reneg); rerr != nil {
			return _buffered_finish_handshake(t, rerr, defer_cb)
		}
		return {}

	case .Error:
		if produced > 0 {
			t.hs.err = herr
			_buffered_submit_send(t, .Handshake_Alert, produced, 0, rem)
			return {}
		}
		return _buffered_finish_handshake(t, herr, defer_cb)
	}
	return {}
}

// --- Full-duplex TX (`send`) & RX (`recv`) ---

buffered_start_send :: proc(conn: ^Connection, bufs: [][]byte, cb: IO_Callback, user_data: rawptr, timeout: time.Duration) -> (t: ^Buffered_Conn, ready: bool) {
	if conn.handle == nil { if cb != nil { cb(conn, 0, TLS_Error.Closed, user_data) }; return nil, false }
	t = (^Buffered_Conn)(conn.handle)
	assert(t.tx.state == .Idle, "concurrent send on same TLS connection; queue sends at a higher layer")

	t.conn = conn
	t.tx   = {cb = cb, ud = user_data}
	if t.socket == {} || (t.phase != .Open && t.phase != .Renegotiating) || (.TX_Corrupted in t.flags) || (.Fatal in t.flags) {
		_buffered_finish_io(t, &t.tx, true, 0, TLS_Error.Closed, true)
		return t, false
	}
	if berr := _buf_list_init(&t.tx_bufs, bufs, t.incoming.allocator); berr != nil {
		_buffered_finish_io(t, &t.tx, true, 0, berr, true)
		return t, false
	}
	t.tx.state    = .Active
	t.tx.deadline = _deadline(timeout)
	t.tx_buf_idx  = 0
	return t, true
}

buffered_sendfile :: proc(conn: ^Connection, _: nbio.Handle, _, _: int, cb: IO_Callback, user_data: rawptr, _: time.Duration) {
	if conn.handle == nil { if cb != nil { cb(conn, 0, TLS_Error.Closed, user_data) }; return }
	t := (^Buffered_Conn)(conn.handle)
	assert(t.tx.state == .Idle, "concurrent send/sendfile on same TLS connection; queue sends at a higher layer")

	t.conn = conn
	t.tx   = {cb = cb, ud = user_data}
	_buffered_finish_io(t, &t.tx, true, 0, TLS_Error.Unsupported, true)
}

buffered_prep_tx :: proc(t: ^Buffered_Conn, defer_cb: bool) -> (src: []byte, outgoing: ^[dynamic]byte, rem: time.Duration, actions: Buffered_Actions, ok: bool) {
	if (.Destroyed in t.flags) || t.tx.state != .Active || t.phase != .Open || t.tx_op != nil { return }
	if (.TX_Corrupted in t.flags) || (.Fatal in t.flags) {
		// If RX set `.Fatal` while an earlier TX was in flight, let caller flush any queued fatal alert.
		if .Fatal in t.flags { actions += {.Flush_Ctrl} }
		_buffered_finish_io(t, &t.tx, true, t.tx.n, TLS_Error.Closed, defer_cb)
		return nil, nil, 0, actions, false
	}

	bufs := _buf_list_slice(&t.tx_bufs)
	for t.tx_buf_idx < len(bufs) && len(bufs[t.tx_buf_idx]) == 0 {
		t.tx_buf_idx += 1
	}
	if t.tx_buf_idx >= len(bufs) {
		_buffered_finish_io(t, &t.tx, true, t.tx.n, nil, defer_cb)
		return
	}

	expired: bool
	rem, expired = _remaining_timeout(t.tx.deadline)
	if expired {
		_buffered_finish_io(t, &t.tx, true, t.tx.n, TLS_Error.Timeout, defer_cb)
		return
	}

	return bufs[t.tx_buf_idx], &t.outgoing, rem, {}, true
}

buffered_after_tx :: proc(
	t:              ^Buffered_Conn,
	plain_consumed: int,
	wire_len:       int,
	eerr:           Error,
	rem:            time.Duration,
	defer_cb:       bool,
) {
	if eerr != nil {
		t.flags += {.TX_Corrupted, .Fatal}
		_buffered_finish_io(t, &t.tx, true, t.tx.n, eerr, defer_cb)
		return
	}
	_buffered_submit_send(t, .Data, wire_len, plain_consumed, rem)
}

buffered_start_recv :: proc(conn: ^Connection, buf: []byte, cb: IO_Callback, user_data: rawptr, timeout: time.Duration) -> (t: ^Buffered_Conn, ready: bool) {
	if conn.handle == nil { if cb != nil { cb(conn, 0, TLS_Error.Closed, user_data) }; return nil, false }
	t = (^Buffered_Conn)(conn.handle)
	assert(t.rx.state == .Idle, "concurrent recv on same TLS connection")

	t.conn = conn
	t.rx   = {cb = cb, ud = user_data}
	if t.socket == {} || (t.phase != .Open && t.phase != .Renegotiating) {
		_buffered_finish_io(t, &t.rx, false, 0, TLS_Error.Closed, true)
		return t, false
	}
	if len(buf) == 0 {
		_buffered_finish_io(t, &t.rx, false, 0, nil, true)
		return t, false
	}

	t.rx.state    = .Active
	t.rx.deadline = _deadline(timeout)
	t.rx_buf      = buf
	return t, true
}

buffered_prep_rx :: proc(t: ^Buffered_Conn, defer_cb: bool) -> (incoming: []byte, rem: time.Duration, ok: bool) {
	if (.Destroyed in t.flags) || t.rx.state != .Active || t.phase != .Open || t.rx_op != nil { return }

	if t.decrypted_off < len(t.decrypted) {
		n := copy(t.rx_buf, t.decrypted[t.decrypted_off:])
		t.decrypted_off += n
		if t.decrypted_off >= len(t.decrypted) {
			clear(&t.decrypted)
			t.decrypted_off = 0
		}
		_buffered_finish_io(t, &t.rx, false, n, nil, defer_cb)
		return
	}
	if .RX_EOF in t.flags {
		_buffered_finish_io(t, &t.rx, false, 0, TLS_Error.Close_Notify, defer_cb)
		return
	}
	if .Fatal in t.flags {
		_buffered_finish_io(t, &t.rx, false, 0, TLS_Error.Closed, defer_cb)
		return
	}

	expired: bool
	rem, expired = _remaining_timeout(t.rx.deadline)
	if expired {
		_buffered_finish_io(t, &t.rx, false, 0, TLS_Error.Timeout, defer_cb)
		return
	}

	if len(t.incoming) == 0 {
		if rerr := _buffered_submit_recv(t, rem, false); rerr != nil {
			_buffered_finish_io(t, &t.rx, false, 0, rerr, defer_cb)
		}
		return
	}

	return t.incoming[:], rem, true
}

// Applies the result of decrypting `t.incoming[:]`.
// `plain` may alias `t.incoming[:consumed]`; it is copied before `t.incoming` is compacted.
buffered_after_rx :: proc(
	t:        ^Buffered_Conn,
	status:   Buffered_Decrypt_Status,
	consumed: int,
	plain:    []byte,
	derr:     Error,
	rem:      time.Duration,
	defer_cb: bool,
) -> (actions: Buffered_Actions) {
	switch status {
	case .Ok:
		written := copy(t.rx_buf, plain)
		overflow_err: Error
		if written < len(plain) {
			clear(&t.decrypted)
			t.decrypted_off = 0
			if _, aerr := append(&t.decrypted, ..plain[written:]); aerr != nil {
				t.flags += {.Fatal}
				overflow_err = aerr
			}
		}
		_buffered_consume_incoming(&t.incoming, consumed)
		_buffered_finish_io(t, &t.rx, false, written, overflow_err, defer_cb)
		return {.Flush_Ctrl}

	case .Want_Read:
		_buffered_consume_incoming(&t.incoming, consumed)
		if rerr := _buffered_submit_recv(t, rem, false); rerr != nil {
			_buffered_finish_io(t, &t.rx, false, 0, rerr, defer_cb)
		}
		return {.Flush_Ctrl}

	case .Close_Notify:
		clear(&t.incoming)
		t.flags += {.RX_EOF}
		_buffered_finish_io(t, &t.rx, false, 0, TLS_Error.Close_Notify, defer_cb)
		return {}

	case .Renegotiate:
		_buffered_consume_incoming(&t.incoming, consumed)
		t.phase = .Renegotiating
		if t.tx_op == nil { return {.Handshake} }
		return {}

	case .Error:
		_buffered_consume_incoming(&t.incoming, consumed)
		t.flags += {.Fatal}
		_buffered_finish_io(t, &t.rx, false, 0, derr, defer_cb)
		return {.Flush_Ctrl}
	}
	return {}
}

// --- Async `nbio` completion handlers ---
// Note: `buffered_on_send` and `buffered_on_recv` keep `t` pinned (`pending_io` unchanged)
// so callers can drive returned `actions` safely before calling `buffered_unpin(t)`.

buffered_on_send :: proc(op: ^nbio.Operation, t: ^Buffered_Conn) -> (actions: Buffered_Actions) {
	t.tx_op = nil
	kind, wire_len, plain_len := t.tx_kind, len(t.outgoing), t.tx_plain_len
	t.tx_kind      = .None
	t.tx_plain_len = 0

	if .Destroyed in t.flags { return {} }

	if op.canceled {
		// Record encryption already advanced the TLS write sequence number before `nbio.send`
		// was submitted; aborting it desynchronizes the TX stream.
		if (.Handshaked in t.flags) && kind != .Close_Notify { t.flags += {.TX_Corrupted} }
		if t.phase == .Closing                                       { _buffered_finish_close(t, nil, false); return {} }
		if t.phase == .Handshaking || t.phase == .Renegotiating      { return {.Handshake} }
		return {.TX}
	}

	if t.phase == .Closing {
		_buffered_finish_close(t, nil, false)
		return {}
	}

	is_reneg := t.phase == .Renegotiating
	switch kind {
	case .None, .Close_Notify:
		return {}

	case .Handshake_Alert:
		if !is_reneg && t.hs.state != .Active { return {} }
		err := t.hs.err
		t.hs.err = nil
		return _buffered_finish_handshake(t, err, false)

	case .Handshake_Finish, .Handshake_Continue:
		if !is_reneg && t.hs.state != .Active { return {} }
		if op.send.err != nil      { return _buffered_finish_handshake(t, _map_nbio_send_err(op.send.err, !is_reneg), false) }
		if op.send.sent < wire_len { return _buffered_finish_handshake(t, is_reneg ? TLS_Error.Closed : TLS_Error.Handshake_Failed, false) }
		return kind == .Handshake_Finish ? _buffered_finish_handshake(t, nil, false) : {.Handshake}

	case .Control:
		if op.send.err != nil || op.send.sent < wire_len {
			t.flags += {.TX_Corrupted}
		}
		if t.phase == .Renegotiating { return {.Handshake} }
		if t.tx.state == .Active     { return {.TX} }
		return {.Flush_Ctrl}

	case .Data:
		if t.tx.state == .Active {
			if op.send.err != nil {
				t.flags += {.TX_Corrupted}
				_buffered_finish_io(t, &t.tx, true, t.tx.n, _map_nbio_send_err(op.send.err, false), false)
			} else if op.send.sent < wire_len {
				t.flags += {.TX_Corrupted}
				_buffered_finish_io(t, &t.tx, true, t.tx.n, TLS_Error.Closed, false)
			} else {
				t.tx.n += plain_len
				bufs := _buf_list_slice(&t.tx_bufs)
				bufs[t.tx_buf_idx] = bufs[t.tx_buf_idx][plain_len:]
			}
		}
		if .Destroyed in t.flags     { return {} }
		if t.phase == .Renegotiating { return {.Handshake} }
		if t.tx.state == .Active     { return {.TX} }
		return {.Flush_Ctrl}
	}
	return {}
}

buffered_on_recv :: proc(op: ^nbio.Operation, t: ^Buffered_Conn) -> (actions: Buffered_Actions) {
	t.rx_op = nil

	if .Destroyed in t.flags { return {} }

	old_len := len(t.incoming) - len(op.recv.bufs[0])
	got     := op.recv.received
	resize(&t.incoming, old_len + max(got, 0))

	if op.canceled {
		if t.phase == .Handshaking || t.phase == .Renegotiating { return {.Handshake} }
		return {.RX}
	}

	if t.phase == .Handshaking || t.phase == .Renegotiating {
		is_reneg := t.phase == .Renegotiating
		if !is_reneg && t.hs.state != .Active { return {} }
		if op.recv.err != nil { return _buffered_finish_handshake(t, _map_nbio_recv_err(op.recv.err, !is_reneg), false) }
		if got == 0           { return _buffered_finish_handshake(t, is_reneg ? TLS_Error.Closed : TLS_Error.Handshake_Failed, false) }
		return {.Handshake}
	}

	if t.rx.state != .Active { return {} }
	if op.recv.err != nil { _buffered_finish_io(t, &t.rx, false, 0, _map_nbio_recv_err(op.recv.err, false), false); return {} }
	if got == 0           { _buffered_finish_io(t, &t.rx, false, 0, TLS_Error.Closed, false); return {} }
	return {.RX}
}

// --- Cancel & async close ---

_buffered_cancel_active :: proc(t: ^Buffered_Conn, include_close: bool) {
	if t.rx_op != nil { nbio.cancel(t.rx_op) }
	if t.tx_op != nil { nbio.cancel(t.tx_op) }

	if t.phase == .Renegotiating {
		t.phase = .Open
	}
	if t.hs.state == .Active {
		_buffered_finish_cb(t, &t.hs, TLS_Error.Canceled, true)
	}
	if t.rx.state == .Active {
		_buffered_finish_io(t, &t.rx, false, 0, TLS_Error.Canceled, true)
	}
	if t.tx.state == .Active {
		_buffered_finish_io(t, &t.tx, true, t.tx.n, TLS_Error.Canceled, true)
	}
	if include_close && t.close_op.state == .Active {
		_buffered_finish_close(t, TLS_Error.Canceled, true)
	}
}

buffered_cancel :: proc(conn: ^Connection) {
	if conn == nil || conn.handle == nil { return }
	t := (^Buffered_Conn)(conn.handle)
	t.conn = conn
	_buffered_cancel_active(t, include_close = true)
}

buffered_start_close :: proc(conn: ^Connection, cb: Callback, user_data: rawptr, timeout: time.Duration) -> (t: ^Buffered_Conn, wait_dur: time.Duration, need_close_notify: bool) {
	if conn.handle == nil { if cb != nil { cb(conn, nil, user_data) }; return nil, 0, false }
	t = (^Buffered_Conn)(conn.handle)
	t.conn = conn

	if t.socket == {} || t.phase == .Closed {
		t.close_op = {state = .Active, cb = cb, ud = user_data}
		_buffered_finish_close(t, nil, true)
		return t, 0, false
	}
	assert(t.phase != .Closing, "duplicate close on same TLS connection")

	can_shutdown := (t.phase == .Open || t.phase == .Renegotiating) && (.TX_Corrupted not_in t.flags) && (.Fatal not_in t.flags)
	_buffered_cancel_active(t, include_close = false)

	wait_dur   = timeout > 0 ? timeout : DEFAULT_CLOSE_TIMEOUT
	t.phase    = .Closing
	t.close_op = {state = .Active, cb = cb, ud = user_data}

	// If a canceled TX send is still draining, let `buffered_on_send` finish close.
	if t.tx_op != nil { return t, 0, false }
	if !can_shutdown  { _buffered_finish_close(t, nil, true); return t, 0, false }
	return t, wait_dur, true
}

buffered_after_close :: proc(t: ^Buffered_Conn, wire_len: int, cerr: Error, wait_dur: time.Duration) {
	if cerr == nil && wire_len > 0 {
		_buffered_submit_send(t, .Close_Notify, wire_len, 0, wait_dur)
		return
	}
	_buffered_finish_close(t, nil, true)
}
