#+vet explicit-allocators
#+build windows
package nbio_tls

import "base:runtime"

import "core:encoding/endian"
import "core:nbio"
import "core:slice"
import win32 "core:sys/windows"
import "core:time"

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

_SCHANNEL_MAX_HS_STEPS      :: 64
_SCHANNEL_MAX_EMPTY_RECORDS :: 16
_SCHANNEL_MAX_RENEGOTIATES  :: 16

_SCHANNEL_ISC_FLAGS :: win32.c_ulong(
	win32.ISC_REQ_USE_SUPPLIED_CREDS | win32.ISC_REQ_ALLOCATE_MEMORY |
	win32.ISC_REQ_CONFIDENTIALITY    | win32.ISC_REQ_REPLAY_DETECT   |
	win32.ISC_REQ_SEQUENCE_DETECT    | win32.ISC_REQ_STREAM          |
	win32.ISC_REQ_EXTENDED_ERROR,
)

_Schannel_Provider_Ctx :: struct {
	allocator:          runtime.Allocator,
	cred_handle:        win32.CredHandle,
	alpn_buf:           []byte, // Pre-encoded `SEC_APPLICATION_PROTOCOLS` wire buffer (nil if unset).
	unsafe_skip_verify: bool,
}

_Schannel_Conn :: struct {
	using transport: Buffered_Conn,
	ctx:             ^_Schannel_Provider_Ctx,
	ctx_handle:      win32.CtxtHandle,
	host_w:          win32.wstring,
	sizes:           win32.SecPkgContext_StreamSizes,

	has_ctx:         bool,
	need_read:       bool,
	hs_steps:        u8,
	empty_records:   u8,
	renegotiates:    u8,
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
		return {}, _map_sspi_error(status, is_handshake = true)
	}

	ctx.allocator          = allocator
	ctx.alpn_buf           = alpn_buf
	ctx.unsafe_skip_verify = config.unsafe_skip_verify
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
	cancel             = buffered_cancel,
	sendfile           = buffered_sendfile,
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
	if _, ok := _validate_client_hostname(hostname); !ok {
		return TLS_Error.Invalid_Hostname
	}
	s := new(_Schannel_Conn, conn.allocator) or_return
	host_w := win32.utf8_to_wstring_alloc(hostname, conn.allocator)
	if host_w == nil {
		free(s, conn.allocator)
		return runtime.Allocator_Error.Out_Of_Memory
	}
	s.ctx    = (^_Schannel_Provider_Ctx)(conn.provider.ctx)
	s.host_w = host_w
	buffered_init(&s.transport, conn, _schannel_on_send, _schannel_on_recv, _schannel_on_defer)
	return nil
}

_schannel_free :: proc(t: ^Buffered_Conn) {
	s     := (^_Schannel_Conn)(t)
	alloc := buffered_allocator(t)
	if s.has_ctx { _ = win32.DeleteSecurityContext(&s.ctx_handle) }
	free(rawptr(s.host_w), alloc)
	free(s, alloc)
}

_schannel_connection_destroy :: proc(conn: ^Connection) {
	if t, should_free := buffered_destroy(conn); should_free {
		_schannel_free(t)
	}
}

_schannel_handshake :: proc(conn: ^Connection, cb: Callback, user_data: rawptr, timeout: time.Duration) {
	if t, ok := buffered_start_handshake(conn, cb, user_data, timeout); ok {
		_schannel_drive(t, {.Handshake}, defer_cb = true)
	}
}

_schannel_send :: proc(conn: ^Connection, bufs: [][]byte, cb: IO_Callback, user_data: rawptr, timeout: time.Duration) {
	if t, ok := buffered_start_send(conn, bufs, cb, user_data, timeout); ok {
		_schannel_drive(t, {.TX}, defer_cb = true)
	}
}

_schannel_recv :: proc(conn: ^Connection, buf: []byte, cb: IO_Callback, user_data: rawptr, timeout: time.Duration) {
	if t, ok := buffered_start_recv(conn, buf, cb, user_data, timeout); ok {
		_schannel_drive(t, {.RX}, defer_cb = true)
	}
}

_schannel_close :: proc(conn: ^Connection, cb: Callback, user_data: rawptr, timeout: time.Duration) {
	if t, wait_dur, need_notify := buffered_start_close(conn, cb, user_data, timeout); need_notify {
		wire_len, cerr := _schannel_engine_close_notify((^_Schannel_Conn)(t), &t.outgoing)
		buffered_after_close(t, wire_len, cerr, wait_dur)
	}
}

_schannel_alpn_protocol :: proc(conn: ^Connection) -> string {
	if conn.handle == nil { return "" }
	s := (^_Schannel_Conn)(conn.handle)
	if !buffered_is_handshaked(&s.transport) || len(s.ctx.alpn_buf) <= 10 { return "" }

	app_proto: win32.SecPkgContext_ApplicationProtocol
	if win32.QueryContextAttributesW(&s.ctx_handle, win32.SECPKG_ATTR_APPLICATION_PROTOCOL, &app_proto) != win32.SEC_E_OK {
		return ""
	}
	if app_proto.ProtoNegoStatus != win32.SEC_APPLICATION_PROTOCOL_NEGOTIATION_STATUS_SUCCESS || app_proto.ProtocolIdSize == 0 {
		return ""
	}
	selected := app_proto.ProtocolId[:app_proto.ProtocolIdSize]
	// Match against the provider's pre-encoded ALPN wire list (`alpn_buf[10:]`) so the
	// returned string borrows stable provider storage with zero per-connection allocation.
	wire := s.ctx.alpn_buf[10:]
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

_schannel_on_send :: proc(op: ^nbio.Operation, t: ^Buffered_Conn) {
	if actions := buffered_on_send(op, t); actions != {} {
		_schannel_drive(t, actions, defer_cb = false)
	}
	if buffered_unpin(t) { _schannel_free(t) }
}

_schannel_on_recv :: proc(op: ^nbio.Operation, t: ^Buffered_Conn) {
	if actions := buffered_on_recv(op, t); actions != {} {
		_schannel_drive(t, actions, defer_cb = false)
	}
	if buffered_unpin(t) { _schannel_free(t) }
}

_schannel_on_defer :: proc(op: ^nbio.Operation, t: ^Buffered_Conn) {
	if buffered_on_defer(op, t) { _schannel_free(t) }
}

_schannel_drive :: proc(t: ^Buffered_Conn, actions: Buffered_Actions, defer_cb: bool) {
	s := (^_Schannel_Conn)(t)
	pending := actions
	for {
		next: Buffered_Actions
		if .Handshake in pending {
			if incoming, outgoing, is_reneg, rem, ok := buffered_prep_handshake(t, defer_cb); ok {
				st, consumed, produced, herr := _schannel_engine_handshake(s, incoming, outgoing, is_reneg)
				next += buffered_after_handshake(t, st, consumed, produced, herr, rem, defer_cb)
			}
		}
		if .RX in pending {
			if incoming, rem, ok := buffered_prep_rx(t, defer_cb); ok {
				st, consumed, plain, derr := _schannel_engine_decrypt(s, incoming)
				next += buffered_after_rx(t, st, consumed, plain, derr, rem, defer_cb)
			}
		}
		if .TX in pending {
			if src, outgoing, rem, _, ok := buffered_prep_tx(t, defer_cb); ok {
				plain_n, wire_n, eerr := _schannel_engine_encrypt(s, outgoing, src)
				buffered_after_tx(t, plain_n, wire_n, eerr, rem, defer_cb)
			}
		}
		next -= {.Flush_Ctrl}
		if next == {} { break }
		pending = next
	}
}

// --- Sans-I/O SSPI engine operations ---

_schannel_extra_consumed :: proc(in_len: int, extra: ^win32.SecBuffer) -> int {
	if extra != nil && extra.BufferType == win32.SECBUFFER_EXTRA && int(extra.cbBuffer) <= in_len {
		return in_len - int(extra.cbBuffer)
	}
	return in_len
}

_schannel_engine_handshake :: proc(
	s:        ^_Schannel_Conn,
	incoming: []byte,
	outgoing: ^[dynamic]byte,
	is_reneg: bool,
) -> (
	status:   Buffered_Handshake_Status,
	consumed: int,
	produced: int,
	err:      Error,
) {
	if s.need_read {
		s.need_read = false
		return .Want_Read, 0, 0, nil
	}

	flags := _SCHANNEL_ISC_FLAGS
	if s.ctx.unsafe_skip_verify { flags |= win32.ISC_REQ_MANUAL_CRED_VALIDATION }

	for {
		if s.hs_steps >= _SCHANNEL_MAX_HS_STEPS {
			return .Error, consumed, 0, is_reneg ? TLS_Error.Alert_Fatal : TLS_Error.Handshake_Failed
		}

		in_slice := incoming[consumed:]
		in_buffers := [2]win32.SecBuffer{
			{cbBuffer = win32.c_ulong(len(in_slice)), BufferType = len(in_slice) > 0 ? win32.SECBUFFER_TOKEN : win32.SECBUFFER_EMPTY, pvBuffer = len(in_slice) > 0 ? raw_data(in_slice) : nil},
			{BufferType = win32.SECBUFFER_EMPTY},
		}
		in_desc   := win32.SecBufferDesc{ulVersion = win32.SECBUFFER_VERSION, cBuffers = 2, pBuffers = &in_buffers[0]}
		alpn_buf  := win32.SecBuffer{cbBuffer = win32.c_ulong(len(s.ctx.alpn_buf)), BufferType = win32.SECBUFFER_APPLICATION_PROTOCOLS, pvBuffer = raw_data(s.ctx.alpn_buf)}
		alpn_desc := win32.SecBufferDesc{ulVersion = win32.SECBUFFER_VERSION, cBuffers = 1, pBuffers = &alpn_buf}
		out_bufs  := [2]win32.SecBuffer{{BufferType = win32.SECBUFFER_TOKEN}, {BufferType = win32.SECBUFFER_ALERT}}
		out_desc  := win32.SecBufferDesc{ulVersion = win32.SECBUFFER_VERSION, cBuffers = 2, pBuffers = &out_bufs[0]}
		out_flags: win32.c_ulong

		existing_ctx := s.has_ctx ? &s.ctx_handle : nil
		input_ptr: ^win32.SecBufferDesc
		if s.has_ctx {
			input_ptr = &in_desc
		} else if len(s.ctx.alpn_buf) > 0 {
			input_ptr = &alpn_desc
		}

		st := win32.InitializeSecurityContextW(
			&s.ctx.cred_handle, existing_ctx, s.host_w, flags,
			0, win32.SECURITY_NATIVE_DREP, input_ptr, 0,
			&s.ctx_handle, &out_desc, &out_flags, nil,
		)
		defer for &ob in out_bufs {
			if ob.pvBuffer != nil { _ = win32.FreeContextBuffer(ob.pvBuffer); ob.pvBuffer = nil }
		}

		if !s.has_ctx && (st == win32.SEC_E_OK || u32(st) == win32.SEC_I_CONTINUE_NEEDED) {
			s.has_ctx = true
		}

		should_send := st == win32.SEC_E_OK || u32(st) == win32.SEC_I_CONTINUE_NEEDED ||
			(win32.FAILED(st) && (out_flags & win32.ISC_REQ_EXTENDED_ERROR) != 0)
		token_len := 0
		if should_send && out_bufs[0].cbBuffer > 0 && out_bufs[0].pvBuffer != nil {
			token_len = int(out_bufs[0].cbBuffer)
			if rerr := non_zero_resize(outgoing, token_len); rerr != nil {
				return .Error, consumed, 0, rerr
			}
			copy(outgoing[:token_len], slice.bytes_from_ptr(out_bufs[0].pvBuffer, token_len))
		}

		if u32(st) == win32.SEC_E_INCOMPLETE_MESSAGE {
			if token_len > 0 {
				s.need_read = true
				return .Want_Write, consumed, token_len, nil
			}
			return .Want_Read, consumed, 0, nil
		}

		s.hs_steps += 1
		if existing_ctx != nil {
			consumed += _schannel_extra_consumed(len(in_slice), &in_buffers[1])
		}

		switch u32(st) {
		case u32(win32.SEC_E_OK):
			if q := win32.QueryContextAttributesW(&s.ctx_handle, win32.SECPKG_ATTR_STREAM_SIZES, &s.sizes); q != win32.SEC_E_OK {
				return .Error, consumed, 0, _map_sspi_error(q, !is_reneg)
			}
			return .Ok, consumed, token_len, nil

		case win32.SEC_I_CONTINUE_NEEDED:
			if token_len > 0 {
				if consumed >= len(incoming) { s.need_read = true }
				return .Want_Write, consumed, token_len, nil
			}
			if consumed >= len(incoming) {
				return .Want_Read, consumed, 0, nil
			}

		case win32.SEC_I_INCOMPLETE_CREDENTIALS:
			s.need_read = false
			if token_len > 0 {
				return .Want_Write, consumed, token_len, nil
			}

		case:
			return .Error, consumed, token_len, _map_sspi_error(st, !is_reneg)
		}
	}
}

_schannel_engine_encrypt :: proc(
	s:        ^_Schannel_Conn,
	outgoing: ^[dynamic]byte,
	plain:    []byte,
) -> (
	plain_consumed: int,
	wire_len:       int,
	err:            Error,
) {
	hdr_sz    := int(s.sizes.cbHeader)
	trl_sz    := int(s.sizes.cbTrailer)
	chunk_len := min(len(plain), int(s.sizes.cbMaximumMessage))
	if rerr := non_zero_resize(outgoing, hdr_sz + chunk_len + trl_sz); rerr != nil {
		return 0, 0, rerr
	}
	copy(outgoing[hdr_sz:hdr_sz + chunk_len], plain[:chunk_len])

	sec_bufs := [4]win32.SecBuffer{
		{cbBuffer = win32.c_ulong(hdr_sz),    BufferType = win32.SECBUFFER_STREAM_HEADER,  pvBuffer = hdr_sz > 0 ? &outgoing[0] : nil},
		{cbBuffer = win32.c_ulong(chunk_len), BufferType = win32.SECBUFFER_DATA,           pvBuffer = &outgoing[hdr_sz]},
		{cbBuffer = win32.c_ulong(trl_sz),    BufferType = win32.SECBUFFER_STREAM_TRAILER, pvBuffer = trl_sz > 0 ? &outgoing[hdr_sz + chunk_len] : nil},
		{BufferType = win32.SECBUFFER_EMPTY},
	}
	desc := win32.SecBufferDesc{ulVersion = win32.SECBUFFER_VERSION, cBuffers = 4, pBuffers = &sec_bufs[0]}
	if st := win32.EncryptMessage(&s.ctx_handle, 0, &desc, 0); st != win32.SEC_E_OK {
		return 0, 0, _map_sspi_error(st)
	}

	enc_hdr, enc_dat, enc_trl := int(sec_bufs[0].cbBuffer), int(sec_bufs[1].cbBuffer), int(sec_bufs[2].cbBuffer)
	wire_len = enc_hdr + enc_dat + enc_trl
	if enc_hdr != hdr_sz || enc_dat != chunk_len {
		off := 0
		for &sb in sec_bufs[:3] {
			if sb.cbBuffer == 0 || sb.pvBuffer == nil { continue }
			part := slice.bytes_from_ptr(sb.pvBuffer, int(sb.cbBuffer))
			copy(outgoing[off:off + len(part)], part)
			off += len(part)
		}
		wire_len = off
	}
	return chunk_len, wire_len, nil
}

_schannel_engine_decrypt :: proc(
	s:        ^_Schannel_Conn,
	incoming: []byte,
) -> (
	status:   Buffered_Decrypt_Status,
	consumed: int,
	plain:    []byte,
	err:      Error,
) {
	for {
		in_slice := incoming[consumed:]
		if len(in_slice) == 0 {
			return .Want_Read, consumed, nil, nil
		}

		sec_bufs := [4]win32.SecBuffer{
			{cbBuffer = win32.c_ulong(len(in_slice)), BufferType = win32.SECBUFFER_DATA, pvBuffer = raw_data(in_slice)},
			{BufferType = win32.SECBUFFER_EMPTY}, {BufferType = win32.SECBUFFER_EMPTY}, {BufferType = win32.SECBUFFER_EMPTY},
		}
		desc := win32.SecBufferDesc{ulVersion = win32.SECBUFFER_VERSION, cBuffers = 4, pBuffers = &sec_bufs[0]}
		st := win32.DecryptMessage(&s.ctx_handle, &desc, 0, nil)

		switch u32(st) {
		case win32.SEC_E_INCOMPLETE_MESSAGE:
			return .Want_Read, consumed, nil, nil

		case u32(win32.SEC_E_OK):
			data_buf, extra_buf: ^win32.SecBuffer
			for &sb in sec_bufs {
				if sb.BufferType == win32.SECBUFFER_DATA && data_buf == nil        { data_buf = &sb }
				else if sb.BufferType == win32.SECBUFFER_EXTRA && extra_buf == nil { extra_buf = &sb }
			}
			consumed += _schannel_extra_consumed(len(in_slice), extra_buf)
			if data_buf != nil && data_buf.cbBuffer > 0 && data_buf.pvBuffer != nil {
				s.empty_records = 0
				s.renegotiates  = 0
				return .Ok, consumed, slice.bytes_from_ptr(data_buf.pvBuffer, int(data_buf.cbBuffer)), nil
			}
			s.empty_records += 1
			if s.empty_records >= _SCHANNEL_MAX_EMPTY_RECORDS {
				return .Error, consumed, nil, TLS_Error.Alert_Fatal
			}

		case win32.SEC_I_CONTEXT_EXPIRED:
			return .Close_Notify, len(incoming), nil, nil

		case win32.SEC_I_RENEGOTIATE:
			// Windows SChannel uses `SEC_I_RENEGOTIATE` for TLS 1.3 post-handshake messages
			// (`NewSessionTicket`, `KeyUpdate`) as well as TLS 1.2 renegotiation.
			s.renegotiates += 1
			if s.renegotiates > _SCHANNEL_MAX_RENEGOTIATES {
				return .Error, consumed, nil, TLS_Error.Alert_Fatal
			}
			extra_buf: ^win32.SecBuffer
			for &sb in sec_bufs { if sb.BufferType == win32.SECBUFFER_EXTRA { extra_buf = &sb; break } }
			consumed += _schannel_extra_consumed(len(in_slice), extra_buf)
			s.hs_steps  = 0
			s.need_read = false
			return .Renegotiate, consumed, nil, nil

		case:
			return .Error, consumed, nil, _map_sspi_error(st)
		}
	}
}

_schannel_engine_close_notify :: proc(s: ^_Schannel_Conn, outgoing: ^[dynamic]byte) -> (wire_len: int, err: Error) {
	shutdown_token: win32.DWORD = win32.SCHANNEL_SHUTDOWN
	in_buf  := win32.SecBuffer{cbBuffer = size_of(shutdown_token), BufferType = win32.SECBUFFER_TOKEN, pvBuffer = &shutdown_token}
	in_desc := win32.SecBufferDesc{ulVersion = win32.SECBUFFER_VERSION, cBuffers = 1, pBuffers = &in_buf}
	if win32.ApplyControlToken(&s.ctx_handle, &in_desc) != win32.SEC_E_OK {
		return 0, nil
	}

	out_buf  := win32.SecBuffer{BufferType = win32.SECBUFFER_TOKEN}
	out_desc := win32.SecBufferDesc{ulVersion = win32.SECBUFFER_VERSION, cBuffers = 1, pBuffers = &out_buf}
	out_flags: win32.c_ulong
	st := win32.InitializeSecurityContextW(
		&s.ctx.cred_handle, &s.ctx_handle, s.host_w, _SCHANNEL_ISC_FLAGS,
		0, win32.SECURITY_NATIVE_DREP, nil, 0,
		&s.ctx_handle, &out_desc, &out_flags, nil,
	)
	if out_buf.pvBuffer == nil { return 0, nil }
	defer _ = win32.FreeContextBuffer(out_buf.pvBuffer)
	if win32.FAILED(st) || out_buf.cbBuffer == 0 { return 0, nil }

	token_len := int(out_buf.cbBuffer)
	non_zero_resize(outgoing, token_len) or_return
	copy(outgoing[:token_len], slice.bytes_from_ptr(out_buf.pvBuffer, token_len))
	return token_len, nil
}

// --- Error mapping ---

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
