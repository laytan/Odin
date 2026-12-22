#+vet explicit-allocators
#+build !js
package nbio_tls

import "base:runtime"

import "core:crypto/cert_store"
import crypto_tls "core:crypto/tls"
import "core:io"
import "core:nbio"
import "core:net"
import "core:os"
import "core:slice"
import "core:strings"
import "core:time"

/*
Configuration for Odin's built-in `core:crypto/tls` provider.
*/
Core_TLS_Config :: struct {
	// Trusted root certificate store; nil uses the OS certificate store automatically.
	cert_store:           ^cert_store.Store,
	// Optional ALPN protocols advertised during handshake (e.g. {.Http_1_1}).
	alpn_protocols:       []crypto_tls.Alpn_Protocols,
	// Debugging / local self-signed servers only — disables certificate verification!
	unsafe_skip_verify:   bool,
	// Optional SSLKEYLOGFILE for decrypting traffic in Wireshark.
	unsafe_secret_logger: ^os.File,
}

_Core_Provider_Ctx :: struct {
	allocator:            runtime.Allocator,
	cert_store:           ^cert_store.Store,
	alpn_protocols:       []crypto_tls.Alpn_Protocols,
	unsafe_skip_verify:   bool,
	unsafe_secret_logger: ^os.File,
}

_Core_Conn :: struct {
	using transport: Buffered_Conn,
	ctx:             ^_Core_Provider_Ctx,
	tls:             crypto_tls.Engine,
	hostname:        string,
}

/*
Creates a fully non-blocking TLS 1.3 `Provider` backed by Odin's pure-Odin `core:crypto/tls`.
Destroy with `destroy(&p)` (or `provider_destroy(&p)`).
*/
@(require_results)
core_tls_provider :: proc(config: Core_TLS_Config = {}, allocator := context.allocator) -> (p: Provider, err: Error) {
	ctx := new(_Core_Provider_Ctx, allocator) or_return
	alpn: []crypto_tls.Alpn_Protocols
	if len(config.alpn_protocols) > 0 {
		a, aerr := slice.clone(config.alpn_protocols, allocator)
		if aerr != nil {
			free(ctx, allocator)
			return {}, aerr
		}
		alpn = a
	}

	ctx^ = _Core_Provider_Ctx{
		allocator            = allocator,
		cert_store           = config.cert_store,
		alpn_protocols       = alpn,
		unsafe_skip_verify   = config.unsafe_skip_verify,
		unsafe_secret_logger = config.unsafe_secret_logger,
	}

	return Provider{
		ctx    = ctx,
		vtable = &_CORE_TLS_VTABLE,
	}, nil
}

@(rodata)
_CORE_TLS_VTABLE := Provider_VTable{
	provider_destroy   = _core_provider_destroy,
	connection_init    = _core_connection_init,
	connection_destroy = _core_connection_destroy,
	handshake          = _core_handshake,
	send               = _core_send,
	recv               = _core_recv,
	close              = _core_close,
	cancel             = buffered_cancel,
	sendfile           = buffered_sendfile,
	alpn_protocol      = _core_alpn_protocol,
}

_core_provider_destroy :: proc(ctx_raw: rawptr) {
	if ctx_raw == nil { return }
	ctx := (^_Core_Provider_Ctx)(ctx_raw)
	delete(ctx.alpn_protocols, ctx.allocator)
	free(ctx, ctx.allocator)
}

_core_connection_init :: proc(conn: ^Connection, hostname: string) -> Error {
	if _, ok := _validate_client_hostname(hostname); !ok {
		return TLS_Error.Invalid_Hostname
	}
	s := new(_Core_Conn, conn.allocator) or_return
	cloned_host, herr := strings.clone(hostname, conn.allocator)
	if herr != nil {
		free(s, conn.allocator)
		return herr
	}
	s.ctx      = (^_Core_Provider_Ctx)(conn.provider.ctx)
	s.hostname = cloned_host
	buffered_init(&s.transport, conn, _core_on_send, _core_on_recv, _core_on_defer)
	return nil
}

_core_free :: proc(t: ^Buffered_Conn) {
	s     := (^_Core_Conn)(t)
	alloc := buffered_allocator(t)
	crypto_tls.engine_destroy(&s.tls)
	delete(s.hostname, alloc)
	free(s, alloc)
}

_core_connection_destroy :: proc(conn: ^Connection) {
	if t, should_free := buffered_destroy(conn); should_free {
		_core_free(t)
	}
}

_core_handshake :: proc(conn: ^Connection, cb: Callback, user_data: rawptr, timeout: time.Duration) {
	if t, ok := buffered_start_handshake(conn, cb, user_data, timeout); ok {
		s := (^_Core_Conn)(t)
		init_err := crypto_tls.engine_init_client(
			&s.tls,
			{
				host_name            = s.hostname,
				store                = s.ctx.cert_store,
				alpn_protocols       = s.ctx.alpn_protocols,
				unsafe_skip_verify   = s.ctx.unsafe_skip_verify,
				unsafe_secret_logger = s.ctx.unsafe_secret_logger,
			},
			buffered_allocator(t),
		)
		if init_err != nil {
			buffered_after_handshake(t, .Error, 0, 0, _map_crypto_tls_error(init_err, is_handshake = true), 0, defer_cb = true)
			return
		}
		_core_drive(t, {.Handshake}, defer_cb = true)
	}
}

_core_send :: proc(conn: ^Connection, bufs: [][]byte, cb: IO_Callback, user_data: rawptr, timeout: time.Duration) {
	if t, ok := buffered_start_send(conn, bufs, cb, user_data, timeout); ok {
		_core_drive(t, {.TX}, defer_cb = true)
	}
}

_core_recv :: proc(conn: ^Connection, buf: []byte, cb: IO_Callback, user_data: rawptr, timeout: time.Duration) {
	if t, ok := buffered_start_recv(conn, buf, cb, user_data, timeout); ok {
		_core_drive(t, {.RX}, defer_cb = true)
	}
}

_core_close :: proc(conn: ^Connection, cb: Callback, user_data: rawptr, timeout: time.Duration) {
	if t, wait_dur, need_notify := buffered_start_close(conn, cb, user_data, timeout); need_notify {
		wire_len, cerr := _core_engine_close_notify((^_Core_Conn)(t), &t.outgoing)
		buffered_after_close(t, wire_len, cerr, wait_dur)
	}
}

_core_alpn_protocol :: proc(conn: ^Connection) -> string {
	if conn.handle == nil { return "" }
	s := (^_Core_Conn)(conn.handle)
	if !buffered_is_handshaked(&s.transport) { return "" }
	return crypto_tls.alpn_protocol_string(s.tls.alpn_protocol)
}

_core_on_send :: proc(op: ^nbio.Operation, t: ^Buffered_Conn) {
	if actions := buffered_on_send(op, t); actions != {} {
		_core_drive(t, actions, defer_cb = false)
	}
	if buffered_unpin(t) { _core_free(t) }
}

_core_on_recv :: proc(op: ^nbio.Operation, t: ^Buffered_Conn) {
	if actions := buffered_on_recv(op, t); actions != {} {
		_core_drive(t, actions, defer_cb = false)
	}
	if buffered_unpin(t) { _core_free(t) }
}

_core_on_defer :: proc(op: ^nbio.Operation, t: ^Buffered_Conn) {
	if buffered_on_defer(op, t) { _core_free(t) }
}

_core_drive :: proc(t: ^Buffered_Conn, actions: Buffered_Actions, defer_cb: bool) {
	s := (^_Core_Conn)(t)
	pending := actions
	if .Handshake in pending {
		if incoming, outgoing, _, rem, ok := buffered_prep_handshake(t, defer_cb); ok {
			st, consumed, produced, herr := _core_engine_handshake(s, incoming, outgoing)
			pending += buffered_after_handshake(t, st, consumed, produced, herr, rem, defer_cb)
		}
	}
	if .RX in pending {
		if incoming, rem, ok := buffered_prep_rx(t, defer_cb); ok {
			st, consumed, plain, derr := _core_engine_decrypt(s, incoming)
			pending += buffered_after_rx(t, st, consumed, plain, derr, rem, defer_cb)
		}
	}
	if .TX in pending {
		if src, outgoing, rem, extra, ok := buffered_prep_tx(t, defer_cb); ok {
			plain_n, wire_n, eerr := _core_engine_encrypt(s, outgoing, src)
			buffered_after_tx(t, plain_n, wire_n, eerr, rem, defer_cb)
		} else {
			pending += extra
		}
	}
	if .Flush_Ctrl in pending && buffered_can_flush_ctrl(t) {
		wire_len, timeout := _core_engine_flush_tx_ctrl(s, &t.outgoing)
		buffered_submit_ctrl(t, wire_len, timeout)
	}
}

// --- Sans-I/O `core:crypto/tls` engine operations ---

_core_engine_handshake :: proc(
	s:        ^_Core_Conn,
	incoming: []byte,
	outgoing: ^[dynamic]byte,
) -> (
	status:   Buffered_Handshake_Status,
	consumed: int,
	produced: int,
	err:      Error,
) {
	if rerr := non_zero_resize(outgoing, crypto_tls.ENGINE_MAX_HANDSHAKE_OUT_SIZE); rerr != nil {
		return .Error, 0, 0, rerr
	}

	st, c, p, herr := crypto_tls.engine_handshake(&s.tls, incoming, outgoing[:])
	switch st {
	case .Ok:         return .Ok, c, p, nil
	case .Want_Write: return .Want_Write, c, p, nil
	case .Want_Read:  return .Want_Read, c, 0, nil
	case .Error:      return .Error, c, p, _map_crypto_tls_error(herr, is_handshake = true)
	}
	unreachable()
}

_core_engine_encrypt :: proc(
	s:        ^_Core_Conn,
	outgoing: ^[dynamic]byte,
	plain:    []byte,
) -> (
	plain_consumed: int,
	wire_len:       int,
	err:            Error,
) {
	if rerr := non_zero_resize(outgoing, crypto_tls.ENGINE_MAX_ENCRYPT_OUT_SIZE); rerr != nil {
		return 0, 0, rerr
	}
	p, w, eerr := crypto_tls.engine_encrypt(&s.tls, outgoing[:], plain)
	if eerr != nil {
		return 0, 0, _map_crypto_tls_error(eerr)
	}
	return p, w, nil
}

_core_engine_decrypt :: proc(
	s:        ^_Core_Conn,
	incoming: []byte,
) -> (
	status:   Buffered_Decrypt_Status,
	consumed: int,
	plain:    []byte,
	err:      Error,
) {
	st, c, p, derr := crypto_tls.engine_decrypt(&s.tls, incoming)
	switch st {
	case .Ok:        return .Ok, c, p, nil
	case .Want_Read: return .Want_Read, c, nil, nil
	case .Want_Write:
		unreachable()
	case .Error:
		if derr == crypto_tls.Protocol_Error.Close_Notify {
			return .Close_Notify, c, nil, nil
		}
		return .Error, c, nil, _map_crypto_tls_error(derr)
	}
	unreachable()
}

_core_engine_close_notify :: proc(s: ^_Core_Conn, outgoing: ^[dynamic]byte) -> (wire_len: int, err: Error) {
	non_zero_resize(outgoing, crypto_tls.ENGINE_MAX_CONTROL_RECORD_SIZE) or_return
	w, cerr := crypto_tls.engine_close_notify(&s.tls, outgoing[:])
	if cerr != nil {
		return 0, _map_crypto_tls_error(cerr)
	}
	return w, nil
}

_core_engine_flush_tx_ctrl :: proc(s: ^_Core_Conn, outgoing: ^[dynamic]byte) -> (wire_len: int, timeout: time.Duration) {
	if !crypto_tls.engine_needs_tx_flush(&s.tls) {
		return 0, 0
	}
	if non_zero_resize(outgoing, crypto_tls.ENGINE_MAX_CONTROL_RECORD_SIZE) != nil {
		return 0, 0
	}
	_, n, err := crypto_tls.engine_encrypt(&s.tls, outgoing[:], nil)
	if err != nil || n <= 0 {
		return 0, 0
	}
	timeout = 5 * time.Second
	if .Fatal in s.flags {
		timeout = DEFAULT_CLOSE_TIMEOUT
	} else if s.tx.state == .Active && s.tx.deadline != {} {
		rem, expired := _remaining_timeout(s.tx.deadline)
		timeout = expired ? time.Millisecond : rem
	}
	return n, timeout
}

// --- Error mapping ---

_map_crypto_tls_error :: proc(err: crypto_tls.Error, is_handshake := false) -> Error {
	if err == nil { return nil }
	_debugf("[nbio/tls:core] raw error (handshake=%v): %v", is_handshake, err)
	switch e in err {
	case runtime.Allocator_Error:
		return e
	case net.TCP_Send_Error:
		return _map_nbio_send_err(e, is_handshake)
	case net.TCP_Recv_Error:
		return _map_nbio_recv_err(e, is_handshake)
	case io.Error:
		if e == .Closed || e == .EOF || e == .Unexpected_EOF {
			return is_handshake ? TLS_Error.Handshake_Failed : TLS_Error.Closed
		}
		return TLS_Error.Backend_Error
	case crypto_tls.General_Error:
		switch e {
		case .Invalid_SNI_Hostname:
			return TLS_Error.Invalid_Hostname
		case .Nonblocking_Socket, .Failed_Key_Share_Generation, .Unsupported_Client_Certificate_Requested:
			return is_handshake ? TLS_Error.Handshake_Failed : TLS_Error.Backend_Error
		}
	case crypto_tls.Protocol_Error:
		#partial switch e {
		case .Close_Notify:
			return TLS_Error.Close_Notify
		case .Handshake_Failure, .Missing_Extension, .Unsupported_Extension, .No_Application_Protocol:
			return TLS_Error.Handshake_Failed
		case .Bad_Certificate, .Unsupported_Certificate, .Certificate_Revoked, .Certificate_Unknown, .Certificate_Required:
			return TLS_Error.Certificate_Invalid
		case .Certificate_Expired:
			return TLS_Error.Certificate_Expired
		case .Unknown_Ca:
			return TLS_Error.Certificate_Unknown_CA
		case .Unrecognized_Name:
			return TLS_Error.Certificate_Hostname_Mismatch
		case .Protocol_Version, .Inappropriate_Fallback, .Insufficient_Security:
			return TLS_Error.Protocol_Version
		case:
			return is_handshake ? TLS_Error.Handshake_Failed : TLS_Error.Alert_Fatal
		}
	}
	return TLS_Error.Backend_Error
}
