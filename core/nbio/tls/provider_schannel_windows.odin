#+vet explicit-allocators
#+build windows
package nbio_tls

import "base:runtime"

import "core:encoding/endian"
import "core:nbio"
import "core:net"
import "core:slice"
import win32 "core:sys/windows"
import "core:time"
import "core:unicode/utf8"

/*
Configuration for Windows' native SSPI/SChannel TLS provider.

Uses the operating system's default strong TLS protocol suite (TLS 1.3 and TLS 1.2 on
Windows 11 / Server 2022 via `SCH_CREDENTIALS`, falling back to `SCHANNEL_CRED` on
older Windows versions) and the Windows certificate store.
*/
Schannel_Config :: struct {
	// Optional ALPN protocols advertised during handshake (e.g. `{"h2", "http/1.1"}`).
	alpn_protocols:           []string,
	// Debugging / local self-signed servers only — disables certificate and hostname verification!
	unsafe_skip_verify:       bool,
	// Ignore CRL/OCSP revocation check errors when offline or on restricted networks.
	disable_revocation_check: bool,
}

_SCHANNEL_INIT_BUF_CAP      :: 32 * 1024
_SCHANNEL_MAX_BUF_CAP       :: 256 * 1024
_SCHANNEL_MAX_HS_STEPS      :: 64
_SCHANNEL_MAX_EMPTY_RECORDS :: 16
_SCHANNEL_MAX_RENEGOTIATES  :: 16

_Schannel_Ctrl  :: enum u8 { Idle, Handshake, Renegotiate, Close, Done }
_Schannel_Op    :: enum u8 { Idle, Active, Done }
_Schannel_Flag  :: enum u8 { Has_Ctx, EOF, TX_Corrupted, Fatal }
_Schannel_Flags :: bit_set[_Schannel_Flag; u8]

_Schannel_IO :: struct {
	state:    _Schannel_Op,
	deadline: time.Time,
	op_conn:  ^Connection,
	cb:       IO_Callback,
	ud:       rawptr,
	n:        int,
	err:      Error,
}

_Schannel_Provider_Ctx :: struct {
	allocator:                runtime.Allocator,
	cred_handle:              win32.CredHandle,
	alpn_buf:                 []byte, // Pre-encoded `SEC_APPLICATION_PROTOCOLS` wire buffer (nil if unset).
	unsafe_skip_verify:       bool,
	disable_revocation_check: bool,
}

_Schannel_Conn_State :: struct {
	socket:       nbio.TCP_Socket,
	ctx:          ^_Schannel_Provider_Ctx,
	ctx_handle:   win32.CtxtHandle,
	host_w:       win32.wstring,
	sizes:        win32.SecPkgContext_StreamSizes,

	flags:        _Schannel_Flags,
	destroyed:    bool,
	pending_io:   int, // Active IOCP ops + pinned callback frame; frees state when `destroyed && pending_io == 0`.

	rx_op:        ^nbio.Operation, // In-flight `nbio.recv` into tail of `incoming`.
	tx_op:        ^nbio.Operation, // In-flight `nbio.send` of `outgoing` (`len(outgoing)` = wire len).
	tx_plain_len: int,             // Plaintext bytes represented by active Data send (0 for hs/close).
	defer_op:     ^nbio.Operation,

	// Preserved handshake completion if `close` is called while handshake is in flight or `.Done`.
	canceled_hs: struct {
		op_conn: ^Connection,
		cb:      Callback,
		ud:      rawptr,
		err:     Error,
	},

	// Handshake, Renegotiation, or Close (mutually exclusive).
	ctrl: struct {
		state:               _Schannel_Ctrl,
		deadline:            time.Time,
		op_conn:             ^Connection,
		cb:                  Callback,
		ud:                  rawptr,
		err:                 Error, // Also holds extended-error alert status while flushing alert token.
		steps:               u8,
		need_read:           bool,
		complete_after_send: bool,
	},

	rx:            _Schannel_IO,
	rx_buf:        []byte,
	rx_empty:      u8,
	rx_reneg:      u8,

	tx:            _Schannel_IO,
	tx_bufs:       _Buf_List,
	tx_buf_idx:    int,
	tx_buf_off:    int,

	incoming:      [dynamic]byte, // `incoming.allocator` also retains `conn.allocator` after `destroy(conn)`.
	decrypted:     [dynamic]byte,
	decrypted_off: int,
	outgoing:      [dynamic]byte,
}

@(require_results)
schannel_provider :: proc(config: Schannel_Config = {}, allocator := context.allocator) -> (p: Provider, err: Error) {
	ctx := new(_Schannel_Provider_Ctx, allocator) or_return

	alpn_buf: []byte
	if len(config.alpn_protocols) > 0 {
		wire_len := 0
		for proto in config.alpn_protocols {
			if len(proto) == 0 || len(proto) > 255 {
				free(ctx, allocator)
				return {}, TLS_Error.Backend_Error
			}
			wire_len += 1 + len(proto)
		}
		if wire_len > int(max(u16)) {
			free(ctx, allocator)
			return {}, TLS_Error.Backend_Error
		}
		// Layout: `SEC_APPLICATION_PROTOCOLS` header (u32 ProtocolListsSize) +
		// `SEC_APPLICATION_PROTOCOL_LIST` (u32 ProtoNegoExt, u16 ProtocolListSize, [wire_len]u8).
		buf, berr := make([]byte, 10 + wire_len, allocator)
		if berr != nil {
			free(ctx, allocator)
			return {}, berr
		}
		endian.put_u32(buf[0:4], .Little, u32(6 + wire_len))
		endian.put_u32(buf[4:8], .Little, win32.SEC_APPLICATION_PROTOCOL_NEGOTIATION_EXT_ALPN)
		endian.put_u16(buf[8:10], .Little, u16(wire_len))
		off := 10
		for proto in config.alpn_protocols {
			buf[off] = u8(len(proto))
			off += 1 + copy(buf[off + 1:], proto)
		}
		alpn_buf = buf
	}

	cred_flags: win32.DWORD = win32.SCH_USE_STRONG_CRYPTO | win32.SCH_CRED_NO_DEFAULT_CREDS
	if config.unsafe_skip_verify {
		cred_flags |= win32.SCH_CRED_MANUAL_CRED_VALIDATION | win32.SCH_CRED_NO_SERVERNAME_CHECK
	} else {
		cred_flags |= win32.SCH_CRED_AUTO_CRED_VALIDATION
		if config.disable_revocation_check {
			cred_flags |= win32.SCH_CRED_IGNORE_NO_REVOCATION_CHECK | win32.SCH_CRED_IGNORE_REVOCATION_OFFLINE
		}
	}

	cred_v5 := win32.SCH_CREDENTIALS{dwVersion = win32.SCH_CREDENTIALS_VERSION, dwFlags = cred_flags}
	status := win32.AcquireCredentialsHandleW(nil, win32.L(win32.UNISP_NAME), win32.SECPKG_CRED_OUTBOUND, nil, &cred_v5, nil, nil, &ctx.cred_handle, nil)
	if status != win32.SEC_E_OK {
		cred_v4 := win32.SCHANNEL_CRED{dwVersion = win32.SCHANNEL_CRED_VERSION, dwFlags = cred_flags}
		status = win32.AcquireCredentialsHandleW(nil, win32.L(win32.UNISP_NAME), win32.SECPKG_CRED_OUTBOUND, nil, &cred_v4, nil, nil, &ctx.cred_handle, nil)
	}
	if status != win32.SEC_E_OK {
		delete(alpn_buf, allocator)
		free(ctx, allocator)
		return {}, _map_sspi_error(status, true)
	}

	ctx.allocator                = allocator
	ctx.alpn_buf                 = alpn_buf
	ctx.unsafe_skip_verify       = config.unsafe_skip_verify
	ctx.disable_revocation_check = config.disable_revocation_check
	return {ctx = ctx, vtable = &_SCHANNEL_VTABLE}, nil
}

@(rodata)
_SCHANNEL_VTABLE := Provider_VTable{
	provider_destroy   = _schannel_provider_destroy,
	connection_init    = _schannel_connection_init,
	connection_destroy = _schannel_connection_destroy,
	handshake          = _schannel_handshake,
	send               = _schannel_send,
	recv               = _schannel_recv,
	close              = _schannel_close,
	cancel             = _schannel_cancel,
	sendfile           = _schannel_sendfile,
	alpn_protocol      = _schannel_alpn_protocol,
}

_schannel_provider_destroy :: proc(ctx_raw: rawptr) {
	if ctx_raw == nil { return }
	ctx := (^_Schannel_Provider_Ctx)(ctx_raw)
	_ = win32.FreeCredentialsHandle(&ctx.cred_handle)
	delete(ctx.alpn_buf, ctx.allocator)
	free(ctx, ctx.allocator)
}

_schannel_connection_init :: proc(conn: ^Connection, hostname: string) -> Error {
	if len(hostname) == 0 || !utf8.valid_string(hostname) { return TLS_Error.Invalid_Hostname }

	state := new(_Schannel_Conn_State, conn.allocator) or_return
	host_w := win32.utf8_to_wstring_alloc(hostname, conn.allocator)
	if host_w == nil {
		free(state, conn.allocator)
		return runtime.Allocator_Error.Out_Of_Memory
	}

	state.socket              = conn.socket
	state.ctx                 = (^_Schannel_Provider_Ctx)(conn.provider.ctx)
	state.host_w              = host_w
	state.incoming.allocator  = conn.allocator
	state.decrypted.allocator = conn.allocator
	state.outgoing.allocator  = conn.allocator
	conn.handle = state
	return nil
}

_schannel_unpin :: proc(state: ^_Schannel_Conn_State) {
	state.pending_io -= 1
	if state.destroyed && state.pending_io == 0 {
		alloc := state.incoming.allocator
		_buf_list_destroy(&state.tx_bufs, alloc)
		if .Has_Ctx in state.flags { _ = win32.DeleteSecurityContext(&state.ctx_handle) }
		delete(state.incoming)
		delete(state.decrypted)
		delete(state.outgoing)
		free(rawptr(state.host_w), alloc)
		free(state, alloc)
	}
}

_schannel_close_socket :: proc(state: ^_Schannel_Conn_State, conn: ^Connection = nil) {
	if state.socket != {} {
		_close_socket(state.socket)
		state.socket = {}
	}
	if conn != nil {
		conn.socket = {}
	}
}

_schannel_connection_destroy :: proc(conn: ^Connection) {
	if conn.handle == nil { return }
	state := (^_Schannel_Conn_State)(conn.handle)
	conn.handle = nil
	state.destroyed = true

	if state.defer_op != nil { nbio.remove(state.defer_op); state.defer_op = nil }
	if state.rx_op != nil    { nbio.cancel(state.rx_op) }
	if state.tx_op != nil    { nbio.cancel(state.tx_op) }

	_schannel_close_socket(state, conn)
	state.canceled_hs = {}
	state.ctrl, state.rx, state.tx = {}, {}, {}
	_buf_list_destroy(&state.tx_bufs, state.incoming.allocator)

	state.pending_io += 1
	_schannel_unpin(state)
}

// --- Non-reentrant completion & socket I/O helpers ---

_schannel_arm_defer :: proc(state: ^_Schannel_Conn_State) {
	if state.defer_op == nil && !state.destroyed {
		state.defer_op = nbio.next_tick_poly(state, _schannel_on_defer)
	}
}

_schannel_finish_ctrl :: proc(state: ^_Schannel_Conn_State, err: Error, defer_cb: bool) {
	is_reneg := state.ctrl.state == .Renegotiate
	eff_err  := err

	if state.ctrl.state == .Close {
		_schannel_close_socket(state, state.ctrl.op_conn)
	} else if eff_err == nil {
		if q := win32.QueryContextAttributesW(&state.ctx_handle, win32.SECPKG_ATTR_STREAM_SIZES, &state.sizes); q != win32.SEC_E_OK {
			eff_err = _map_sspi_error(q, !is_reneg)
		}
	}

	if is_reneg {
		state.ctrl = {}
		if eff_err != nil {
			state.flags += {.Fatal, .TX_Corrupted}
			_schannel_finish_io(state, &state.rx, false, 0, eff_err, defer_cb)
			if !state.destroyed && state.tx.state == .Active {
				_schannel_finish_io(state, &state.tx, true, state.tx.n, eff_err, defer_cb)
			}
			return
		}
		if state.rx.state == .Active {
			_schannel_step_rx(state, defer_cb)
		}
		if !state.destroyed && state.ctrl.state == .Idle && state.tx.state == .Active {
			_schannel_step_tx(state, defer_cb)
		}
		return
	}

	if defer_cb {
		if state.ctrl.cb == nil { state.ctrl = {}; return }
		state.ctrl.state = .Done
		state.ctrl.err   = eff_err
		_schannel_arm_defer(state)
		return
	}
	op_conn, cb, ud := state.ctrl.op_conn, state.ctrl.cb, state.ctrl.ud
	state.ctrl = {}
	if cb != nil && !state.destroyed { cb(op_conn, eff_err, ud) }
}

_schannel_finish_io :: proc(state: ^_Schannel_Conn_State, op: ^_Schannel_IO, is_tx: bool, n: int, err: Error, defer_cb: bool) {
	if is_tx { _buf_list_destroy(&state.tx_bufs, state.incoming.allocator); state.tx_buf_idx = 0; state.tx_buf_off = 0 }
	if defer_cb {
		if op.cb == nil { op^ = {}; return }
		op.state = .Done
		op.n     = n
		op.err   = err
		_schannel_arm_defer(state)
		return
	}
	op_conn, cb, ud := op.op_conn, op.cb, op.ud
	op^ = {}
	if cb != nil && !state.destroyed { cb(op_conn, n, err, ud) }
}

_schannel_on_defer :: proc(_: ^nbio.Operation, state: ^_Schannel_Conn_State) {
	state.defer_op = nil
	if state.destroyed { return }

	state.pending_io += 1
	defer _schannel_unpin(state)

	if state.canceled_hs.cb != nil {
		op_conn, cb, ud, err := state.canceled_hs.op_conn, state.canceled_hs.cb, state.canceled_hs.ud, state.canceled_hs.err
		state.canceled_hs = {}
		cb(op_conn, err, ud)
	}
	if !state.destroyed && state.ctrl.state == .Done {
		op_conn, cb, ud, err := state.ctrl.op_conn, state.ctrl.cb, state.ctrl.ud, state.ctrl.err
		state.ctrl = {}
		if cb != nil { cb(op_conn, err, ud) }
	}
	if !state.destroyed && state.rx.state == .Done { _schannel_finish_io(state, &state.rx, false, state.rx.n, state.rx.err, false) }
	if !state.destroyed && state.tx.state == .Done { _schannel_finish_io(state, &state.tx, true, state.tx.n, state.tx.err, false) }
}

_schannel_submit_send :: proc(state: ^_Schannel_Conn_State, wire_len, plain_len: int, timeout: time.Duration) {
	assert(state.tx_op == nil)
	resize(&state.outgoing, wire_len)
	state.tx_plain_len = plain_len
	state.pending_io  += 1
	bufs := [1][]byte{state.outgoing[:wire_len]}
	state.tx_op = nbio.send_poly(state.socket, bufs[:], state, _schannel_on_send, all = true, timeout = timeout)
}

_schannel_submit_recv :: proc(state: ^_Schannel_Conn_State, timeout: time.Duration, is_hs: bool) -> Error {
	assert(state.rx_op == nil)
	old_len := len(state.incoming)
	if old_len >= _SCHANNEL_MAX_BUF_CAP { return is_hs ? TLS_Error.Handshake_Failed : TLS_Error.Alert_Fatal }

	target_cap := min(_SCHANNEL_MAX_BUF_CAP, max(cap(state.incoming), max(_SCHANNEL_INIT_BUF_CAP, old_len + 16 * 1024)))
	if target_cap > cap(state.incoming) { reserve(&state.incoming, target_cap) or_return }
	read_end := min(_SCHANNEL_MAX_BUF_CAP, cap(state.incoming))
	resize(&state.incoming, read_end) or_return

	state.pending_io += 1
	bufs := [1][]byte{state.incoming[old_len:read_end]}
	state.rx_op = nbio.recv_poly(state.socket, bufs[:], state, _schannel_on_recv, all = false, timeout = timeout)
	return nil
}

_schannel_keep_extra :: proc(incoming: ^[dynamic]byte, extra: ^win32.SecBuffer) {
	if extra != nil && extra.BufferType == win32.SECBUFFER_EXTRA && extra.cbBuffer > 0 {
		extra_len := int(extra.cbBuffer)
		if extra_len <= len(incoming^) {
			if start := len(incoming^) - extra_len; start > 0 { copy(incoming[:extra_len], incoming[start:]) }
			resize(incoming, extra_len)
			return
		}
	}
	clear(incoming)
}

_schannel_map_send_err :: proc(err: nbio.Send_Error, is_hs: bool) -> Error {
	#partial switch e in err {
	case net.TCP_Send_Error:
		if e == .Timeout           { return is_hs ? TLS_Error.Handshake_Timeout : TLS_Error.Timeout }
		if e == .Connection_Closed { return is_hs ? TLS_Error.Handshake_Failed : TLS_Error.Closed }
		return e
	}
	return is_hs ? TLS_Error.Handshake_Failed : TLS_Error.Backend_Error
}

_schannel_map_recv_err :: proc(err: nbio.Recv_Error, is_hs: bool) -> Error {
	#partial switch e in err {
	case net.TCP_Recv_Error:
		if e == .Timeout           { return is_hs ? TLS_Error.Handshake_Timeout : TLS_Error.Timeout }
		if e == .Connection_Closed { return is_hs ? TLS_Error.Handshake_Failed : TLS_Error.Closed }
		return e
	}
	return is_hs ? TLS_Error.Handshake_Failed : TLS_Error.Backend_Error
}

// --- Handshake & renegotiation ---

_schannel_handshake :: proc(conn: ^Connection, cb: Callback, user_data: rawptr, timeout: time.Duration) {
	if conn.handle == nil { if cb != nil { cb(conn, TLS_Error.Closed, user_data) }; return }
	state := (^_Schannel_Conn_State)(conn.handle)
	assert(state.ctrl.state == .Idle, "concurrent or duplicate handshake on same TLS connection")

	state.ctrl = {state = .Handshake, deadline = _deadline(timeout), op_conn = conn, cb = cb, ud = user_data}
	_schannel_step_handshake(state, true)
}

_schannel_step_handshake :: proc(state: ^_Schannel_Conn_State, defer_cb: bool) {
	if state.destroyed || (state.ctrl.state != .Handshake && state.ctrl.state != .Renegotiate) { return }
	if state.rx_op != nil || state.tx_op != nil { return }

	is_reneg := state.ctrl.state == .Renegotiate
	flags: win32.c_ulong =
		win32.ISC_REQ_USE_SUPPLIED_CREDS | win32.ISC_REQ_ALLOCATE_MEMORY |
		win32.ISC_REQ_CONFIDENTIALITY | win32.ISC_REQ_REPLAY_DETECT |
		win32.ISC_REQ_SEQUENCE_DETECT | win32.ISC_REQ_STREAM | win32.ISC_REQ_EXTENDED_ERROR
	if state.ctx.unsafe_skip_verify { flags |= win32.ISC_REQ_MANUAL_CRED_VALIDATION }

	for {
		if state.ctrl.steps >= _SCHANNEL_MAX_HS_STEPS {
			_schannel_finish_ctrl(state, is_reneg ? TLS_Error.Alert_Fatal : TLS_Error.Handshake_Failed, defer_cb)
			return
		}
		rem, expired := _remaining_timeout(state.ctrl.deadline)
		if expired {
			_schannel_finish_ctrl(state, is_reneg ? TLS_Error.Timeout : TLS_Error.Handshake_Timeout, defer_cb)
			return
		}
		if state.ctrl.need_read {
			state.ctrl.need_read = false
			if rerr := _schannel_submit_recv(state, rem, !is_reneg); rerr != nil { _schannel_finish_ctrl(state, rerr, defer_cb) }
			return
		}

		in_buffers := [2]win32.SecBuffer{
			{cbBuffer = win32.c_ulong(len(state.incoming)), BufferType = len(state.incoming) > 0 ? win32.SECBUFFER_TOKEN : win32.SECBUFFER_EMPTY, pvBuffer = len(state.incoming) > 0 ? raw_data(state.incoming) : nil},
			{BufferType = win32.SECBUFFER_EMPTY},
		}
		in_desc  := win32.SecBufferDesc{ulVersion = win32.SECBUFFER_VERSION, cBuffers = 2, pBuffers = &in_buffers[0]}
		alpn_buf := win32.SecBuffer{cbBuffer = win32.c_ulong(len(state.ctx.alpn_buf)), BufferType = win32.SECBUFFER_APPLICATION_PROTOCOLS, pvBuffer = raw_data(state.ctx.alpn_buf)}
		alpn_desc := win32.SecBufferDesc{ulVersion = win32.SECBUFFER_VERSION, cBuffers = 1, pBuffers = &alpn_buf}
		out_bufs := [2]win32.SecBuffer{{BufferType = win32.SECBUFFER_TOKEN}, {BufferType = win32.SECBUFFER_ALERT}}
		out_desc := win32.SecBufferDesc{ulVersion = win32.SECBUFFER_VERSION, cBuffers = 2, pBuffers = &out_bufs[0]}
		out_flags: win32.c_ulong

		has_ctx      := .Has_Ctx in state.flags
		existing_ctx := has_ctx ? &state.ctx_handle : nil
		input_ptr: ^win32.SecBufferDesc
		if has_ctx {
			input_ptr = &in_desc
		} else if len(state.ctx.alpn_buf) > 0 {
			input_ptr = &alpn_desc
		}
		status := win32.InitializeSecurityContextW(
			&state.ctx.cred_handle, existing_ctx, state.host_w, flags,
			0, win32.SECURITY_NATIVE_DREP, input_ptr, 0,
			&state.ctx_handle, &out_desc, &out_flags, nil,
		)
		defer for &ob in out_bufs {
			if ob.pvBuffer != nil { _ = win32.FreeContextBuffer(ob.pvBuffer); ob.pvBuffer = nil }
		}

		if !has_ctx && (status == win32.SEC_E_OK || u32(status) == win32.SEC_I_CONTINUE_NEEDED) {
			state.flags += {.Has_Ctx}
		}

		should_send := status == win32.SEC_E_OK || u32(status) == win32.SEC_I_CONTINUE_NEEDED ||
			(win32.FAILED(status) && (out_flags & win32.ISC_REQ_EXTENDED_ERROR) != 0)
		token_len := 0
		if should_send && out_bufs[0].cbBuffer > 0 && out_bufs[0].pvBuffer != nil {
			token_len = int(out_bufs[0].cbBuffer)
			if rerr := resize(&state.outgoing, token_len); rerr != nil { _schannel_finish_ctrl(state, rerr, defer_cb); return }
			copy(state.outgoing[:token_len], slice.bytes_from_ptr(out_bufs[0].pvBuffer, token_len))
		}

		if u32(status) == win32.SEC_E_INCOMPLETE_MESSAGE {
			state.ctrl.need_read = true
			if token_len > 0 { _schannel_submit_send(state, token_len, 0, rem); return }
			continue
		}
		state.ctrl.steps += 1
		if existing_ctx != nil { _schannel_keep_extra(&state.incoming, &in_buffers[1]) }

		switch u32(status) {
		case u32(win32.SEC_E_OK):
			if token_len > 0 { state.ctrl.complete_after_send = true; _schannel_submit_send(state, token_len, 0, rem); return }
			_schannel_finish_ctrl(state, nil, defer_cb)
			return
		case win32.SEC_I_CONTINUE_NEEDED:
			if len(state.incoming) == 0 { state.ctrl.need_read = true }
			if token_len > 0 { _schannel_submit_send(state, token_len, 0, rem); return }
		case win32.SEC_I_INCOMPLETE_CREDENTIALS:
			state.ctrl.need_read = false
			if token_len > 0 { _schannel_submit_send(state, token_len, 0, rem); return }
		case:
			mapped := _map_sspi_error(status, !is_reneg)
			if token_len > 0 { state.ctrl.err = mapped; _schannel_submit_send(state, token_len, 0, rem); return }
			_schannel_finish_ctrl(state, mapped, defer_cb)
			return
		}
	}
}

// --- Full-duplex TX (`send`) & RX (`recv`) ---

_schannel_send :: proc(conn: ^Connection, bufs: [][]byte, cb: IO_Callback, user_data: rawptr, timeout: time.Duration) {
	if conn.handle == nil { if cb != nil { cb(conn, 0, TLS_Error.Closed, user_data) }; return }
	state := (^_Schannel_Conn_State)(conn.handle)
	assert(state.tx.state == .Idle, "concurrent send on same TLS connection; queue sends at a higher layer")

	state.tx = {op_conn = conn, cb = cb, ud = user_data}
	if state.socket == {} || (.Has_Ctx not_in state.flags) || state.sizes.cbMaximumMessage == 0 || (.TX_Corrupted in state.flags) {
		_schannel_finish_io(state, &state.tx, true, 0, TLS_Error.Closed, true)
		return
	}
	if berr := _buf_list_init(&state.tx_bufs, bufs, state.incoming.allocator); berr != nil {
		_schannel_finish_io(state, &state.tx, true, 0, berr, true)
		return
	}
	state.tx.state    = .Active
	state.tx.deadline = _deadline(timeout)
	state.tx_buf_idx, state.tx_buf_off = 0, 0
	_schannel_step_tx(state, true)
}

_schannel_sendfile :: proc(conn: ^Connection, _: nbio.Handle, _, _: int, cb: IO_Callback, user_data: rawptr, _: time.Duration) {
	if conn.handle == nil { if cb != nil { cb(conn, 0, TLS_Error.Closed, user_data) }; return }
	state := (^_Schannel_Conn_State)(conn.handle)
	assert(state.tx.state == .Idle, "concurrent send/sendfile on same TLS connection; queue sends at a higher layer")

	state.tx = {op_conn = conn, cb = cb, ud = user_data}
	_schannel_finish_io(state, &state.tx, true, 0, TLS_Error.Unsupported, true)
}

_schannel_alpn_protocol :: proc(conn: ^Connection) -> string {
	if conn.handle == nil { return "" }
	state := (^_Schannel_Conn_State)(conn.handle)
	if (.Has_Ctx not_in state.flags) || len(state.ctx.alpn_buf) <= 10 { return "" }

	app_proto: win32.SecPkgContext_ApplicationProtocol
	if win32.QueryContextAttributesW(&state.ctx_handle, win32.SECPKG_ATTR_APPLICATION_PROTOCOL, &app_proto) != win32.SEC_E_OK {
		return ""
	}
	if app_proto.ProtoNegoStatus != win32.SEC_APPLICATION_PROTOCOL_NEGOTIATION_STATUS_SUCCESS || app_proto.ProtocolIdSize == 0 {
		return ""
	}
	selected := app_proto.ProtocolId[:app_proto.ProtocolIdSize]
	// Match against the provider's pre-encoded ALPN wire list (`alpn_buf[10:]`) so the
	// returned string borrows stable provider storage with zero per-connection allocation.
	wire := state.ctx.alpn_buf[10:]
	for off := 0; off < len(wire); {
		n := int(wire[off])
		off += 1
		if off + n > len(wire) { break }
		entry := wire[off:off + n]
		if slice.equal(entry, selected) {
			return string(entry)
		}
		off += n
	}
	return ""
}

_schannel_step_tx :: proc(state: ^_Schannel_Conn_State, defer_cb: bool) {
	if state.destroyed || state.tx.state != .Active || state.ctrl.state == .Renegotiate || state.ctrl.state == .Close || state.tx_op != nil { return }
	if .TX_Corrupted in state.flags { _schannel_finish_io(state, &state.tx, true, state.tx.n, TLS_Error.Closed, defer_cb); return }

	bufs := _buf_list_slice(&state.tx_bufs)
	for state.tx_buf_idx < len(bufs) && state.tx_buf_off >= len(bufs[state.tx_buf_idx]) {
		state.tx_buf_idx += 1; state.tx_buf_off = 0
	}
	if state.tx_buf_idx >= len(bufs) { _schannel_finish_io(state, &state.tx, true, state.tx.n, nil, defer_cb); return }

	rem, expired := _remaining_timeout(state.tx.deadline)
	if expired { _schannel_finish_io(state, &state.tx, true, state.tx.n, TLS_Error.Timeout, defer_cb); return }

	hdr_sz  := int(state.sizes.cbHeader)
	trl_sz  := int(state.sizes.cbTrailer)
	max_msg := int(state.sizes.cbMaximumMessage) if state.sizes.cbMaximumMessage > 0 else 16 * 1024

	src       := bufs[state.tx_buf_idx][state.tx_buf_off:]
	chunk_len := min(len(src), max_msg)
	if rerr := resize(&state.outgoing, hdr_sz + chunk_len + trl_sz); rerr != nil {
		_schannel_finish_io(state, &state.tx, true, state.tx.n, rerr, defer_cb)
		return
	}
	copy(state.outgoing[hdr_sz:hdr_sz + chunk_len], src[:chunk_len])

	sec_bufs := [4]win32.SecBuffer{
		{cbBuffer = win32.c_ulong(hdr_sz),    BufferType = win32.SECBUFFER_STREAM_HEADER,  pvBuffer = hdr_sz > 0 ? &state.outgoing[0] : nil},
		{cbBuffer = win32.c_ulong(chunk_len), BufferType = win32.SECBUFFER_DATA,           pvBuffer = &state.outgoing[hdr_sz]},
		{cbBuffer = win32.c_ulong(trl_sz),    BufferType = win32.SECBUFFER_STREAM_TRAILER, pvBuffer = trl_sz > 0 ? &state.outgoing[hdr_sz + chunk_len] : nil},
		{BufferType = win32.SECBUFFER_EMPTY},
	}
	desc := win32.SecBufferDesc{ulVersion = win32.SECBUFFER_VERSION, cBuffers = 4, pBuffers = &sec_bufs[0]}
	if status := win32.EncryptMessage(&state.ctx_handle, 0, &desc, 0); status != win32.SEC_E_OK {
		state.flags += {.TX_Corrupted, .Fatal}
		_schannel_finish_io(state, &state.tx, true, state.tx.n, _map_sspi_error(status), defer_cb)
		return
	}

	enc_hdr, enc_dat, enc_trl := int(sec_bufs[0].cbBuffer), int(sec_bufs[1].cbBuffer), int(sec_bufs[2].cbBuffer)
	wire_len := enc_hdr + enc_dat + enc_trl
	if enc_hdr != hdr_sz || enc_dat != chunk_len {
		off := 0
		for &sb in sec_bufs[:3] {
			if sb.cbBuffer == 0 || sb.pvBuffer == nil { continue }
			part := slice.bytes_from_ptr(sb.pvBuffer, int(sb.cbBuffer))
			copy(state.outgoing[off:off + len(part)], part)
			off += len(part)
		}
		wire_len = off
	}
	_schannel_submit_send(state, wire_len, chunk_len, rem)
}

_schannel_recv :: proc(conn: ^Connection, buf: []byte, cb: IO_Callback, user_data: rawptr, timeout: time.Duration) {
	if conn.handle == nil { if cb != nil { cb(conn, 0, TLS_Error.Closed, user_data) }; return }
	state := (^_Schannel_Conn_State)(conn.handle)
	assert(state.rx.state == .Idle, "concurrent recv on same TLS connection")

	state.rx = {op_conn = conn, cb = cb, ud = user_data}
	if state.socket == {} || (.Has_Ctx not_in state.flags) || state.sizes.cbMaximumMessage == 0 {
		_schannel_finish_io(state, &state.rx, false, 0, TLS_Error.Closed, true)
		return
	}
	if len(buf) == 0 { _schannel_finish_io(state, &state.rx, false, 0, nil, true); return }

	state.rx.state    = .Active
	state.rx.deadline = _deadline(timeout)
	state.rx_buf      = buf
	state.rx_empty, state.rx_reneg = 0, 0
	_schannel_step_rx(state, true)
}

_schannel_step_rx :: proc(state: ^_Schannel_Conn_State, defer_cb: bool) {
	if state.destroyed || state.rx.state != .Active || state.ctrl.state == .Renegotiate || state.ctrl.state == .Close || state.rx_op != nil { return }

	if state.decrypted_off < len(state.decrypted) {
		n := copy(state.rx_buf, state.decrypted[state.decrypted_off:])
		state.decrypted_off += n
		if state.decrypted_off >= len(state.decrypted) { clear(&state.decrypted); state.decrypted_off = 0 }
		_schannel_finish_io(state, &state.rx, false, n, nil, defer_cb)
		return
	}
	if .EOF in state.flags { _schannel_finish_io(state, &state.rx, false, 0, TLS_Error.Close_Notify, defer_cb); return }

	for {
		rem, expired := _remaining_timeout(state.rx.deadline)
		if expired { _schannel_finish_io(state, &state.rx, false, 0, TLS_Error.Timeout, defer_cb); return }

		if len(state.incoming) == 0 {
			if rerr := _schannel_submit_recv(state, rem, false); rerr != nil { _schannel_finish_io(state, &state.rx, false, 0, rerr, defer_cb) }
			return
		}

		sec_bufs := [4]win32.SecBuffer{
			{cbBuffer = win32.c_ulong(len(state.incoming)), BufferType = win32.SECBUFFER_DATA, pvBuffer = raw_data(state.incoming)},
			{BufferType = win32.SECBUFFER_EMPTY}, {BufferType = win32.SECBUFFER_EMPTY}, {BufferType = win32.SECBUFFER_EMPTY},
		}
		desc := win32.SecBufferDesc{ulVersion = win32.SECBUFFER_VERSION, cBuffers = 4, pBuffers = &sec_bufs[0]}
		status := win32.DecryptMessage(&state.ctx_handle, &desc, 0, nil)

		switch u32(status) {
		case win32.SEC_E_INCOMPLETE_MESSAGE:
			if rerr := _schannel_submit_recv(state, rem, false); rerr != nil { _schannel_finish_io(state, &state.rx, false, 0, rerr, defer_cb) }
			return

		case u32(win32.SEC_E_OK):
			data_buf, extra_buf: ^win32.SecBuffer
			for &sb in sec_bufs {
				if sb.BufferType == win32.SECBUFFER_DATA && data_buf == nil        { data_buf = &sb }
				else if sb.BufferType == win32.SECBUFFER_EXTRA && extra_buf == nil { extra_buf = &sb }
			}
			written := 0
			if data_buf != nil && data_buf.cbBuffer > 0 && data_buf.pvBuffer != nil {
				plain := slice.bytes_from_ptr(data_buf.pvBuffer, int(data_buf.cbBuffer))
				written = copy(state.rx_buf, plain)
				if written < len(plain) {
					clear(&state.decrypted); state.decrypted_off = 0
					if _, aerr := append(&state.decrypted, ..plain[written:]); aerr != nil {
						_schannel_keep_extra(&state.incoming, extra_buf)
						_schannel_finish_io(state, &state.rx, false, written, aerr, defer_cb)
						return
					}
				}
			}
			_schannel_keep_extra(&state.incoming, extra_buf)
			if written > 0 { _schannel_finish_io(state, &state.rx, false, written, nil, defer_cb); return }

			state.rx_empty += 1
			if state.rx_empty >= _SCHANNEL_MAX_EMPTY_RECORDS {
				state.flags += {.Fatal}
				_schannel_finish_io(state, &state.rx, false, 0, TLS_Error.Alert_Fatal, defer_cb)
				return
			}

		case win32.SEC_I_CONTEXT_EXPIRED:
			clear(&state.incoming)
			state.flags += {.EOF}
			_schannel_finish_io(state, &state.rx, false, 0, TLS_Error.Close_Notify, defer_cb)
			return

		case win32.SEC_I_RENEGOTIATE:
			state.rx_reneg += 1
			if state.rx_reneg > _SCHANNEL_MAX_RENEGOTIATES {
				state.flags += {.Fatal}
				_schannel_finish_io(state, &state.rx, false, 0, TLS_Error.Alert_Fatal, defer_cb)
				return
			}
			extra_buf: ^win32.SecBuffer
			for &sb in sec_bufs { if sb.BufferType == win32.SECBUFFER_EXTRA { extra_buf = &sb; break } }
			_schannel_keep_extra(&state.incoming, extra_buf)

			state.ctrl = {state = .Renegotiate, deadline = state.rx.deadline}
			if state.tx_op == nil { _schannel_step_handshake(state, defer_cb) }
			return

		case:
			state.flags += {.Fatal}
			_schannel_finish_io(state, &state.rx, false, 0, _map_sspi_error(status), defer_cb)
			return
		}
	}
}

// --- Async `nbio` completion callbacks ---

_schannel_on_send :: proc(op: ^nbio.Operation, state: ^_Schannel_Conn_State) {
	state.tx_op = nil
	wire_len, plain_len := len(state.outgoing), state.tx_plain_len
	state.tx_plain_len = 0
	defer _schannel_unpin(state)

	if state.destroyed { return }

	if op.canceled {
		// `EncryptMessage` already advanced the TLS write sequence number before `nbio.send`
		// was submitted; aborting it (even at `sent == 0`) desynchronizes the TX stream.
		if plain_len > 0 { state.flags += {.TX_Corrupted} }
		if state.ctrl.state == .Close                                              { _schannel_finish_ctrl(state, nil, false) }
		else if state.ctrl.state == .Handshake || state.ctrl.state == .Renegotiate { _schannel_step_handshake(state, false) }
		else                                                                       { _schannel_step_tx(state, false) }
		return
	}

	if state.ctrl.state == .Close { _schannel_finish_ctrl(state, nil, false); return }

	if plain_len == 0 {
		is_reneg := state.ctrl.state == .Renegotiate
		if state.ctrl.err != nil            { _schannel_finish_ctrl(state, state.ctrl.err, false) }
		else if op.send.err != nil          { _schannel_finish_ctrl(state, _schannel_map_send_err(op.send.err, !is_reneg), false) }
		else if op.send.sent < wire_len     { _schannel_finish_ctrl(state, is_reneg ? TLS_Error.Closed : TLS_Error.Handshake_Failed, false) }
		else if state.ctrl.complete_after_send { _schannel_finish_ctrl(state, nil, false) }
		else                                { _schannel_step_handshake(state, false) }
		return
	}

	if state.tx.state == .Active {
		if op.send.err != nil {
			state.flags += {.TX_Corrupted}
			_schannel_finish_io(state, &state.tx, true, state.tx.n, _schannel_map_send_err(op.send.err, false), false)
		} else if op.send.sent < wire_len {
			state.flags += {.TX_Corrupted}
			_schannel_finish_io(state, &state.tx, true, state.tx.n, TLS_Error.Closed, false)
		} else {
			state.tx.n       += plain_len
			state.tx_buf_off += plain_len
		}
	}

	if state.destroyed { return }
	if state.ctrl.state == .Renegotiate { _schannel_step_handshake(state, false) } else { _schannel_step_tx(state, false) }
}

_schannel_on_recv :: proc(op: ^nbio.Operation, state: ^_Schannel_Conn_State) {
	state.rx_op = nil
	defer _schannel_unpin(state)

	if state.destroyed { return }

	old_len := len(state.incoming) - len(op.recv.bufs[0])
	got     := op.recv.received
	resize(&state.incoming, old_len + max(got, 0))

	if op.canceled {
		if state.ctrl.state == .Handshake || state.ctrl.state == .Renegotiate { _schannel_step_handshake(state, false) }
		else                                                                  { _schannel_step_rx(state, false) }
		return
	}

	if state.ctrl.state == .Handshake || state.ctrl.state == .Renegotiate {
		is_reneg := state.ctrl.state == .Renegotiate
		if op.recv.err != nil { _schannel_finish_ctrl(state, _schannel_map_recv_err(op.recv.err, !is_reneg), false) }
		else if got == 0      { _schannel_finish_ctrl(state, is_reneg ? TLS_Error.Closed : TLS_Error.Handshake_Failed, false) }
		else                  { _schannel_step_handshake(state, false) }
		return
	}

	if state.rx.state != .Active { return }
	if op.recv.err != nil { _schannel_finish_io(state, &state.rx, false, 0, _schannel_map_recv_err(op.recv.err, false), false) }
	else if got == 0      { _schannel_finish_io(state, &state.rx, false, 0, TLS_Error.Closed, false) }
	else                  { _schannel_step_rx(state, false) }
}

// --- Cancel & async close ---

_schannel_cancel_slots :: proc(state: ^_Schannel_Conn_State, include_close: bool) {
	if state.rx_op != nil { nbio.cancel(state.rx_op) }
	if state.tx_op != nil && (include_close || state.ctrl.state != .Close) { nbio.cancel(state.tx_op) }

	if state.ctrl.state == .Renegotiate {
		state.ctrl = {}
	} else if state.ctrl.state == .Handshake || (include_close && state.ctrl.state == .Close) {
		_schannel_finish_ctrl(state, TLS_Error.Canceled, true)
	}
	if state.rx.state == .Active { _schannel_finish_io(state, &state.rx, false, 0, TLS_Error.Canceled, true) }
	if state.tx.state == .Active { _schannel_finish_io(state, &state.tx, true, state.tx.n, TLS_Error.Canceled, true) }
}

_schannel_cancel :: proc(conn: ^Connection) {
	if conn.handle == nil { return }
	state := (^_Schannel_Conn_State)(conn.handle)
	_schannel_cancel_slots(state, true)
}

_schannel_preserve_ctrl_cb :: proc(state: ^_Schannel_Conn_State, cancel_active_hs: bool) {
	if cancel_active_hs && state.ctrl.state == .Handshake {
		if state.ctrl.cb != nil {
			state.canceled_hs = {op_conn = state.ctrl.op_conn, cb = state.ctrl.cb, ud = state.ctrl.ud, err = TLS_Error.Canceled}
			_schannel_arm_defer(state)
		}
		state.ctrl = {}
	} else if state.ctrl.state == .Done && state.ctrl.cb != nil {
		state.canceled_hs = {op_conn = state.ctrl.op_conn, cb = state.ctrl.cb, ud = state.ctrl.ud, err = state.ctrl.err}
		_schannel_arm_defer(state)
		state.ctrl = {}
	}
}

_schannel_close :: proc(conn: ^Connection, cb: Callback, user_data: rawptr, timeout: time.Duration) {
	if conn.handle == nil { if cb != nil { cb(conn, nil, user_data) }; return }
	state := (^_Schannel_Conn_State)(conn.handle)

	if state.socket == {} {
		_schannel_preserve_ctrl_cb(state, false)
		state.ctrl = {op_conn = conn, cb = cb, ud = user_data}
		_schannel_finish_ctrl(state, nil, true)
		return
	}
	assert(state.ctrl.state != .Close, "duplicate close on same TLS connection")

	can_shutdown := (.Has_Ctx in state.flags) && state.sizes.cbMaximumMessage > 0 && (.TX_Corrupted not_in state.flags) && (.Fatal not_in state.flags)
	_schannel_preserve_ctrl_cb(state, true)
	_schannel_cancel_slots(state, false)

	wait_dur := timeout > 0 ? timeout : DEFAULT_CLOSE_TIMEOUT
	state.ctrl = {state = .Close, deadline = _deadline(wait_dur), op_conn = conn, cb = cb, ud = user_data}

	// If a canceled TX send is still draining in IOCP, let `_schannel_on_send` finish close.
	if state.tx_op != nil { return }
	if !can_shutdown      { _schannel_finish_ctrl(state, nil, true); return }

	shutdown_token: win32.DWORD = win32.SCHANNEL_SHUTDOWN
	in_buf  := win32.SecBuffer{cbBuffer = size_of(shutdown_token), BufferType = win32.SECBUFFER_TOKEN, pvBuffer = &shutdown_token}
	in_desc := win32.SecBufferDesc{ulVersion = win32.SECBUFFER_VERSION, cBuffers = 1, pBuffers = &in_buf}
	if win32.ApplyControlToken(&state.ctx_handle, &in_desc) == win32.SEC_E_OK {
		out_buf  := win32.SecBuffer{BufferType = win32.SECBUFFER_TOKEN}
		out_desc := win32.SecBufferDesc{ulVersion = win32.SECBUFFER_VERSION, cBuffers = 1, pBuffers = &out_buf}
		out_flags: win32.c_ulong
		flags: win32.c_ulong =
			win32.ISC_REQ_SEQUENCE_DETECT | win32.ISC_REQ_REPLAY_DETECT |
			win32.ISC_REQ_CONFIDENTIALITY | win32.ISC_REQ_EXTENDED_ERROR |
			win32.ISC_REQ_ALLOCATE_MEMORY | win32.ISC_REQ_STREAM

		status := win32.InitializeSecurityContextW(
			&state.ctx.cred_handle, &state.ctx_handle, state.host_w, flags,
			0, win32.SECURITY_NATIVE_DREP, nil, 0,
			&state.ctx_handle, &out_desc, &out_flags, nil,
		)
		if out_buf.pvBuffer != nil {
			defer _ = win32.FreeContextBuffer(out_buf.pvBuffer)
			if !win32.FAILED(status) && out_buf.cbBuffer > 0 {
				token_len := int(out_buf.cbBuffer)
				if resize(&state.outgoing, token_len) == nil {
					copy(state.outgoing[:token_len], slice.bytes_from_ptr(out_buf.pvBuffer, token_len))
					_schannel_submit_send(state, token_len, 0, wait_dur)
					return
				}
			}
		}
	}
	_schannel_finish_ctrl(state, nil, true)
}

_map_sspi_error :: proc(status: win32.SECURITY_STATUS, is_handshake := false) -> Error {
	if u32(status) != u32(win32.SEC_E_OK) {
		_debugf("[nbio/tls:schannel] raw SECURITY_STATUS=0x%08x (handshake=%v)", u32(status), is_handshake)
	}
	switch u32(status) {
	case u32(win32.SEC_E_OK):            return nil
	case win32.SEC_E_INSUFFICIENT_MEMORY: return runtime.Allocator_Error.Out_Of_Memory
	case win32.SEC_E_CERT_EXPIRED, win32.CERT_E_EXPIRED:
		return TLS_Error.Certificate_Expired
	case win32.SEC_E_UNTRUSTED_ROOT, win32.CERT_E_UNTRUSTEDROOT, win32.CERT_E_UNTRUSTEDTESTROOT:
		return TLS_Error.Certificate_Unknown_CA
	case win32.SEC_E_WRONG_PRINCIPAL, win32.CERT_E_CN_NO_MATCH:
		return TLS_Error.Certificate_Hostname_Mismatch
	case win32.SEC_E_CERT_UNKNOWN, win32.SEC_E_CERT_WRONG_USAGE, win32.CERT_E_PURPOSE,
	     win32.CERT_E_CHAINING, win32.CERT_E_REVOKED, win32.CERT_E_REVOCATION_FAILURE,
	     win32.CERT_E_WRONG_USAGE, win32.CERT_E_INVALID_POLICY, win32.CERT_E_INVALID_NAME,
	     win32.TRUST_E_CERT_SIGNATURE, win32.TRUST_E_BASIC_CONSTRAINTS, win32.TRUST_E_EXPLICIT_DISTRUST,
	     win32.CRYPT_E_REVOKED, win32.CRYPT_E_NO_REVOCATION_CHECK, win32.CRYPT_E_REVOCATION_OFFLINE:
		return TLS_Error.Certificate_Invalid
	case win32.SEC_E_ALGORITHM_MISMATCH, win32.SEC_E_UNSUPPORTED_FUNCTION, win32.SEC_E_DOWNGRADE_DETECTED:
		return TLS_Error.Protocol_Version
	case win32.SEC_E_APPLICATION_PROTOCOL_MISMATCH:
		return TLS_Error.Handshake_Failed
	case win32.SEC_I_CONTEXT_EXPIRED, win32.SEC_E_CONTEXT_EXPIRED:
		return TLS_Error.Close_Notify
	case win32.SEC_E_ILLEGAL_MESSAGE, win32.SEC_E_INVALID_TOKEN, win32.SEC_E_MESSAGE_ALTERED, win32.SEC_E_OUT_OF_SEQUENCE:
		return is_handshake ? TLS_Error.Handshake_Failed : TLS_Error.Alert_Fatal
	case:
		return is_handshake ? TLS_Error.Handshake_Failed : TLS_Error.Backend_Error
	}
}
