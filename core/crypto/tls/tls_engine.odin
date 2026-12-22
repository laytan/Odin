package tls

import "base:intrinsics"
import "base:runtime"
import "core:bytes"
import "core:crypto/aead"
import "core:crypto/aes"
import "core:crypto/cert_store"
import "core:crypto/hash"
import "core:crypto/x509"
import "core:encoding/endian"
import "core:io"
import "core:net"
import "core:os"
import "core:sync"

// Sufficient output buffer for any single `engine_handshake` step (ClientHello or final flight).
ENGINE_MAX_HANDSHAKE_OUT_SIZE  :: 4096
// Maximum wire size of a sealed control record (Alert or KeyUpdate).
ENGINE_MAX_CONTROL_RECORD_SIZE :: TLS_RECORD_HEADER_SIZE + 5 + TLS13_AEAD_OVERHEAD
// Sufficient output buffer for `engine_encrypt` to coalesce a pending KeyUpdate + max AppData record.
ENGINE_MAX_ENCRYPT_OUT_SIZE    :: ENGINE_MAX_CONTROL_RECORD_SIZE + TLS_RECORD_HEADER_SIZE + TLS13_MAX_PAYLOAD_SIZE + TLS13_AEAD_OVERHEAD

// Configuration for a sans-I/O TLS 1.3 client `Engine`.
Engine_Config :: struct {
	// Peer hostname or IP literal for SNI & certificate verification.
	// Must remain valid until the handshake completes or `engine_destroy` is called.
	host_name:            string,
	// Trusted root certificate store; nil verifies against the operating system's roots.
	store:                ^cert_store.Store,
	// Optional ALPN protocols advertised during handshake.
	// Must remain valid until the handshake completes or `engine_destroy` is called.
	alpn_protocols:       []Alpn_Protocols,
	// Debugging / local self-signed servers only — disables certificate verification!
	unsafe_skip_verify:   bool,
	// Optional SSLKEYLOGFILE for decrypting traffic in Wireshark.
	// Borrowed; NOT closed by `engine_destroy`.
	unsafe_secret_logger: ^os.File,
}

// Status returned by `engine_handshake` and `engine_decrypt`.
Engine_Status :: enum u8 {
	Ok,         // Handshake complete, or `engine_decrypt` yielded application plaintext.
	Want_Read,  // Caller must append more incoming wire bytes and retry.
	Want_Write, // Caller must flush `out_buf[:produced]` and retry.
	Error,      // Protocol/crypto/EOF error (check `produced` or `engine_needs_tx_flush` for an alert).
}

_Engine_Phase :: enum u8 {
	None,
	Handshaking,
	Established,
	Failed,
}

_Engine_HS_Phase :: enum u8 {
	Emit_Client_Hello,
	Wait_Server_Hello,
	Wait_Encrypted_Extensions,
	Wait_Cert_Or_Cert_Req,
	Wait_Certificate,
	Wait_Certificate_Verify,
	Wait_Finished,
}

_Engine_Key_Update :: enum u8 {
	None,
	Not_Requested,
	Requested,
}

_Engine_Handshake :: struct {
	phase:             _Engine_HS_Phase,
	config:            Engine_Config,
	sni_host:          string,
	cipher_suites:     []Cipher_Suite,

	ephemeral_keys:    Ephemeral_Keys,
	client_hello_body: []byte,
	client_random:     [RANDOM_SIZE]byte,
	client_session_id: [LEGACY_SESSION_ID_SIZE]byte,

	handshake_keys:    Handshake_Keys,
	running_hash:      hash.Context,

	msgs_buf:          [dynamic]byte,
	msgs_off:          int,
	allow_ccs:         bool,

	got_cert_request:  bool,
	cert_request_ctx:  [dynamic; 255]byte,

	leaf_cert:         x509.Certificate,
	leaf_data:         []byte,
}

/*
Sans-I/O TLS 1.3 protocol engine (buffer-in / buffer-out, no sockets or threads).

Zero-initialized `Engine{}` is valid and safe to pass to `engine_destroy`.
Once established, `engine_decrypt` (RX) and `engine_encrypt`/`engine_close_notify` (TX)
operate on disjoint AEAD state and coordinate via atomics, so a dedicated RX thread and a
dedicated TX thread may drive them concurrently.
*/
Engine :: struct {
	cipher_suite:  Cipher_Suite,
	alpn_protocol: Alpn_Protocols,

	_secrets:               Connection_Secrets,
	_handshake:             ^_Engine_Handshake,
	_allocator:             runtime.Allocator,
	_phase:                 _Engine_Phase,
	_rx_closed:             bool,
	_tx_closed:             bool,
	_pending_tx_key_update: _Engine_Key_Update,
	_pending_tx_alert:      u16, // 0 = none, otherwise `u16(Alert_Description) + 1`.
	_useless_records:       u8,
	_last_peer_rekey_gen:   u64,
}

// Initializes `eng` for a TLS 1.3 client handshake.
// Call `engine_destroy` to sanitize secrets and release resources.
@(require_results)
engine_init_client :: proc(
	eng:       ^Engine,
	config:    Engine_Config,
	allocator: runtime.Allocator = context.allocator,
) -> Error {
	if len(config.host_name) > SNI_MAX_HOSTNAME_SIZE {
		return General_Error.Invalid_SNI_Hostname
	}

	hs := new(_Engine_Handshake, allocator) or_return
	hs.phase            = .Emit_Client_Hello
	hs.config           = config
	// `server_name` MUST be a FQDN and not an IP address.
	hs.sni_host         = net.parse_address(config.host_name) == nil ? config.host_name : ""
	hs.cipher_suites    = aes.is_hardware_accelerated() ? CIPHER_SUITES_HW_AES : CIPHER_SUITES
	hs.msgs_buf.allocator = allocator

	engine_destroy(eng)
	eng^ = Engine{
		_handshake = hs,
		_allocator = allocator,
		_phase     = .Handshaking,
	}
	return nil
}

// Sanitizes all cryptographic secrets and frees any handshake state on `eng`.
// Safe to call multiple times or on a zero-initialized `Engine`.
engine_destroy :: proc(eng: ^Engine) {
	if eng == nil { return }
	_engine_free_handshake(eng)
	// Do not close the caller-owned `unsafe_secret_logger`.
	eng._secrets.unsafe_secret_logger = nil
	clear_connection_secrets(&eng._secrets)
	eng^ = {}
}

// Returns true when `eng` has a queued control record (`KeyUpdate` or fatal `Alert`) that
// should be flushed via `engine_encrypt(eng, out_buf, nil)` even if no data send is pending.
@(require_results)
engine_needs_tx_flush :: proc(eng: ^Engine) -> bool {
	if eng == nil || sync.atomic_load_explicit(&eng._tx_closed, .Acquire) {
		return false
	}
	if sync.atomic_load_explicit(&eng._pending_tx_alert, .Acquire) != 0 {
		return true
	}
	if sync.atomic_load_explicit(&eng._phase, .Acquire) != .Established {
		return false
	}
	return sync.atomic_load_explicit(&eng._pending_tx_key_update, .Acquire) != .None
}

/*
Advances the TLS 1.3 handshake using incoming wire bytes in `in_buf` and writing outgoing
wire bytes into `out_buf` (recommended size >= `ENGINE_MAX_HANDSHAKE_OUT_SIZE`).

- `in_buf[:consumed]` may be decrypted in-place; `in_buf[consumed:]` is untouched.
- On `.Ok`, the handshake is established; if `produced > 0`, the caller MUST transmit
  `out_buf[:produced]` (the client final flight) before any application records.
- On `.Want_Write`, transmit `out_buf[:produced]` and call `engine_handshake` again.
- On `.Want_Read`, compact `in_buf` by `consumed`, append more wire bytes, and retry.
- On `.Error`, if `produced > 0`, `out_buf[:produced]` contains a TLS alert for best-effort send.
*/
@(require_results)
engine_handshake :: proc(
	eng:     ^Engine,
	in_buf:  []byte,
	out_buf: []byte,
) -> (
	status:   Engine_Status,
	consumed: int,
	produced: int,
	err:      Error,
) {
	if eng == nil {
		return .Error, 0, 0, io.Error.Closed
	}
	phase := sync.atomic_load_explicit(&eng._phase, .Acquire)
	if phase == .Established {
		return .Ok, 0, 0, nil
	}
	if phase != .Handshaking || eng._handshake == nil {
		return .Error, 0, 0, io.Error.Closed
	}

	hs := eng._handshake
	for {
		msg: []byte
		if hs.phase >= .Wait_Encrypted_Extensions {
			need_more: bool
			alert_len: int
			perr: Error
			msg, need_more, alert_len, perr = _engine_pull_hs_msg(eng, in_buf, &consumed, out_buf)
			if perr != nil {
				return .Error, consumed, alert_len, perr
			}
			if need_more {
				return .Want_Read, consumed, 0, nil
			}
		}

		switch hs.phase {
		case .Emit_Client_Hello:
			if !init_ephemeral_keys(&hs.ephemeral_keys, SUPPORTED_GROUPS) {
				return _engine_hs_fail(eng, out_buf, General_Error.Failed_Key_Share_Generation, false, true)
			}
			ch_buf: Buffer
			buffer_init(&ch_buf, out_buf)
			client_random, session_id, ch_err := build_client_hello(
				&ch_buf,
				&hs.ephemeral_keys,
				hs.cipher_suites,
				hs.sni_host,
				hs.config.alpn_protocols,
			)
			if ch_err != nil {
				return _engine_hs_fail(eng, out_buf, ch_err, false, true)
			}
			copy(hs.client_random[:], client_random)
			copy(hs.client_session_id[:], session_id)

			body := buffer_bytes_at(&ch_buf, TLS_RECORD_HEADER_SIZE)
			cloned, clone_err := bytes.clone_safe(body, eng._allocator)
			if clone_err != nil {
				return _engine_hs_fail(eng, out_buf, clone_err, false, true)
			}
			hs.client_hello_body = cloned
			hs.phase = .Wait_Server_Hello
			return .Want_Write, consumed, buffer_len(&ch_buf), nil

		case .Wait_Server_Hello:
			// Note: Some TLS 1.3 implementations do not bother parsing alerts
			// sent in response to a ServerHello, as they are not protected by
			// the handshake key.
			// We limit the size of unprotected records to that of a single
			// maximum sized TLS 1.3 record.
			for {
				ct, payload, rec_consumed, need_more, rerr := _engine_parse_raw_record(in_buf[consumed:], .Handshake, false)
				if need_more {
					return .Want_Read, consumed, 0, nil
				}
				consumed += rec_consumed
				if ct == .Alert {
					if len(payload) == 2 {
						aerr := alert_to_error(Alert_Level(payload[0]), Alert_Description(payload[1]))
						return _engine_hs_fail(eng, out_buf, aerr, false, true, consumed)
					}
					return _engine_hs_fail(eng, out_buf, Protocol_Error.Decode_Error, false, true, consumed)
				}
				if rerr != nil {
					return _engine_hs_fail(eng, out_buf, rerr, true, true, consumed)
				}
				if len(payload) == 0 || len(hs.msgs_buf) + len(payload) > TLS13_MAX_RECORD_SIZE {
					return _engine_hs_fail(eng, out_buf, Protocol_Error.Decode_Error, true, true, consumed)
				}
				if _, aerr := append(&hs.msgs_buf, ..payload); aerr != nil {
					return _engine_hs_fail(eng, out_buf, aerr, false, true, consumed)
				}

				if len(hs.msgs_buf) < 4 {
					continue
				}
				if Handshake_Type(hs.msgs_buf[0]) != .Server_Hello {
					return _engine_hs_fail(eng, out_buf, Protocol_Error.Unexpected_Message, true, true, consumed)
				}
				payload_len := int(endian.unchecked_get_unsigned_be(hs.msgs_buf[1:], 24))
				total := 4 + payload_len
				if total > TLS13_MAX_RECORD_SIZE || len(hs.msgs_buf) > total {
					return _engine_hs_fail(eng, out_buf, Protocol_Error.Decode_Error, true, true, consumed)
				}
				if len(hs.msgs_buf) < total {
					continue
				}

				cr := hs.config.unsafe_secret_logger != nil ? hs.client_random[:] : nil
				cs, sh_err := parse_server_hello(
					hs.msgs_buf[:total],
					&eng._secrets,
					&hs.handshake_keys,
					&hs.ephemeral_keys,
					&hs.running_hash,
					hs.client_hello_body,
					hs.client_session_id[:],
					cr,
					hs.cipher_suites,
					hs.config.unsafe_secret_logger,
					eng._allocator,
				)
				if sh_err != nil {
					return _engine_hs_fail(eng, out_buf, sh_err, true, true, consumed)
				}

				eng.cipher_suite = cs
				delete(hs.client_hello_body, eng._allocator)
				hs.client_hello_body = nil
				clear(&hs.msgs_buf)
				hs.msgs_off  = 0
				hs.allow_ccs = true
				hs.phase     = .Wait_Encrypted_Extensions
				break
			}

		case .Wait_Encrypted_Extensions:
			if Handshake_Type(msg[0]) != .Encrypted_Extensions {
				return _engine_hs_fail(eng, out_buf, Protocol_Error.Unexpected_Message, true, false, consumed)
			}
			alpn, ee_err := parse_encrypted_extensions(msg[4:], hs.sni_host, hs.config.alpn_protocols)
			if ee_err != nil {
				return _engine_hs_fail(eng, out_buf, ee_err, true, false, consumed)
			}
			eng.alpn_protocol = alpn
			hash.update(&hs.running_hash, msg)
			_engine_consume_hs_msg(hs, len(msg))
			hs.phase = .Wait_Cert_Or_Cert_Req

		case .Wait_Cert_Or_Cert_Req:
			if Handshake_Type(msg[0]) != .Certificate_Request {
				hs.phase = .Wait_Certificate
				continue
			}
			msg_buf: Buffer
			buffer_init(&msg_buf, msg[4:], true)
			req_ctx, cr_err := parse_certificate_request(&msg_buf)
			if cr_err != nil {
				if _, ok := cr_err.(Protocol_Error); !ok {
					return _engine_hs_fail(eng, out_buf, Protocol_Error.Decode_Error, true, false, consumed)
				}
				return _engine_hs_fail(eng, out_buf, cr_err, true, false, consumed)
			}
			append(&hs.cert_request_ctx, ..req_ctx)
			hs.got_cert_request = true
			hash.update(&hs.running_hash, msg)
			_engine_consume_hs_msg(hs, len(msg))
			hs.phase = .Wait_Certificate

		case .Wait_Certificate:
			if Handshake_Type(msg[0]) != .Certificate {
				return _engine_hs_fail(eng, out_buf, Protocol_Error.Unexpected_Message, true, false, consumed)
			}
			msg_buf: Buffer
			buffer_init(&msg_buf, msg[4:], true)
			leaf_cert, leaf_data, cert_err := parse_certificate(
				&msg_buf,
				hs.config.host_name,
				hs.config.store,
				hs.config.unsafe_skip_verify,
				eng._allocator,
			)
			if cert_err != nil {
				if leaf_data != nil {
					x509.destroy(&leaf_cert, eng._allocator)
					delete(leaf_data, eng._allocator)
				}
				if _, ok := cert_err.(Protocol_Error); !ok {
					return _engine_hs_fail(eng, out_buf, Protocol_Error.Decode_Error, true, false, consumed)
				}
				return _engine_hs_fail(eng, out_buf, cert_err, true, false, consumed)
			}
			hs.leaf_cert = leaf_cert
			hs.leaf_data = leaf_data
			hash.update(&hs.running_hash, msg)
			_engine_consume_hs_msg(hs, len(msg))
			hs.phase = .Wait_Certificate_Verify

		case .Wait_Certificate_Verify:
			if Handshake_Type(msg[0]) != .Certificate_Verify {
				return _engine_hs_fail(eng, out_buf, Protocol_Error.Unexpected_Message, true, false, consumed)
			}
			alert, cv_err := verify_certificate_verify(msg[4:], &hs.leaf_cert, &hs.running_hash)
			x509.destroy(&hs.leaf_cert, eng._allocator)
			delete(hs.leaf_data, eng._allocator)
			hs.leaf_cert = {}
			hs.leaf_data = nil
			if cv_err != nil {
				return _engine_hs_fail_alert(eng, out_buf, cv_err, alert, false, consumed)
			}
			hash.update(&hs.running_hash, msg)
			_engine_consume_hs_msg(hs, len(msg))
			hs.phase = .Wait_Finished

		case .Wait_Finished:
			if Handshake_Type(msg[0]) != .Finished {
				return _engine_hs_fail(eng, out_buf, Protocol_Error.Unexpected_Message, true, false, consumed)
			}
			if !verify_connection_finished(&eng._secrets, &hs.running_hash, msg[4:], true) {
				return _engine_hs_fail(eng, out_buf, Protocol_Error.Decrypt_Error, true, false, consumed)
			}
			hash.update(&hs.running_hash, msg)
			_engine_consume_hs_msg(hs, len(msg))
			if hs.msgs_off != len(hs.msgs_buf) {
				return _engine_hs_fail(eng, out_buf, Protocol_Error.Unexpected_Message, true, false, consumed)
			}

			// Emit ChangeCipherSpec + optional empty Certificate + Finished.
			out_off := 0
			if len(out_buf) < TLS_RECORD_HEADER_SIZE + 1 {
				return _engine_hs_fail(eng, out_buf, io.Error.Short_Buffer, false, false, consumed)
			}
			ccs_buf: Buffer
			buffer_init(&ccs_buf, out_buf[out_off:])
			buffer_unchecked_write_u8(&ccs_buf, u8(Content_Type.Change_Cipher_Spec))
			buffer_unchecked_write_u16(&ccs_buf, TLS12_PROTOCOL_VERSION)
			buffer_unchecked_write_u16(&ccs_buf, 1)
			buffer_unchecked_write_u8(&ccs_buf, 0x01)
			out_off += buffer_len(&ccs_buf)

			// Derive application traffic secrets using transcript up through server Finished (RFC 8446 §7.1).
			app_transcript := hs.running_hash

			if hs.got_cert_request {
				req_ctx := hs.cert_request_ctx[:]
				body_sz := 1 + len(req_ctx) + 3
				inner: [4 + 1 + 255 + 3]byte = ---
				ib: Buffer
				buffer_init(&ib, inner[:])
				buffer_unchecked_write_u8(&ib, u8(Handshake_Type.Certificate))
				buffer_unchecked_write_u24(&ib, body_sz)
				buffer_unchecked_write_u8(&ib, u8(len(req_ctx)))
				buffer_unchecked_write_bytes(&ib, req_ctx)
				buffer_unchecked_write_u24(&ib, 0)
				cert_msg := inner[:4 + body_sz]
				hash.update(&hs.running_hash, cert_msg)
				n_cert, cerr := _engine_seal_record(&eng._secrets, out_buf[out_off:], .Handshake, cert_msg)
				if cerr != nil {
					return _engine_hs_fail(eng, out_buf, cerr, false, false, consumed)
				}
				out_off += n_cert
			}

			hash_len := hash.DIGEST_SIZES[eng._secrets.hash]
			fin_inner: [4 + hash.MAX_DIGEST_SIZE]byte = ---
			fin_inner[0] = u8(Handshake_Type.Finished)
			endian.unchecked_put_unsigned_be(fin_inner[1:], u64(hash_len), 24)
			derive_connection_finished(&eng._secrets, &hs.running_hash, fin_inner[4:4 + hash_len], true)
			n_fin, ferr := _engine_seal_record(&eng._secrets, out_buf[out_off:], .Handshake, fin_inner[:4 + hash_len])
			if ferr != nil {
				return _engine_hs_fail(eng, out_buf, ferr, false, false, consumed)
			}
			out_off += n_fin

			// Switch to application traffic keys and drop handshake state.
			finished_connection_secrets(&eng._secrets, &hs.handshake_keys, &app_transcript)
			hash.reset(&app_transcript)
			_engine_free_handshake(eng)
			eng._last_peer_rekey_gen = eng._secrets.server_aead.gen - 1
			sync.atomic_store_explicit(&eng._phase, .Established, .Release)
			return .Ok, consumed, out_off, nil
		}
	}
}

/*
Decrypts records from `in_buf` in-place until application plaintext is produced, more input
is required, or an EOF/error occurs.

- Pure RX operation: never mutates TX AEAD state.
- Returns `.Ok`, `.Want_Read`, or `.Error` (never `.Want_Write`).
- `plain` (when `status == .Ok`) aliases memory inside `in_buf[:consumed]`; callers MUST
  copy or consume `plain` before compacting `in_buf` by `consumed`.
- `in_buf[consumed:]` is never modified.
- Handles `NewSessionTicket`, `KeyUpdate`, `User_Canceled`, and empty records transparently.
- On `.Error` with `err == Protocol_Error.Close_Notify`, RX is closed while TX remains usable.
- On fatal `.Error` or peer-requested `KeyUpdate`, check `engine_needs_tx_flush(eng)` and
  call `engine_encrypt(eng, out_buf, nil)` on the TX side to seal the queued control record.
*/
@(require_results)
engine_decrypt :: proc(
	eng:    ^Engine,
	in_buf: []byte,
) -> (
	status:   Engine_Status,
	consumed: int,
	plain:    []byte,
	err:      Error,
) {
	if eng == nil || sync.atomic_load_explicit(&eng._phase, .Acquire) != .Established {
		return .Error, 0, nil, io.Error.Closed
	}
	if eng._rx_closed {
		return .Error, 0, nil, Protocol_Error.Close_Notify
	}

	MAX_USELESS_RECORDS :: 16
	aead_state := &eng._secrets.server_aead

	for {
		// Error out on a spam of empty records or `user_canceled` alerts.
		if eng._useless_records >= MAX_USELESS_RECORDS {
			return _engine_rx_fail(eng, io.Error.No_Progress, true, consumed)
		}

		_, _, rec_consumed, need_more, rerr := _engine_parse_raw_record(in_buf[consumed:], .Application_Data, true)
		if need_more {
			return .Want_Read, consumed, nil, nil
		}
		record := in_buf[consumed : consumed + rec_consumed]
		consumed += rec_consumed

		if rerr != nil {
			return _engine_rx_fail(eng, rerr, true, consumed)
		}

		inner_ct, dec_plain, uerr := _engine_unseal_record(&eng._secrets, record)
		// See: https://bugs.openjdk.org/browse/JDK-8323517
		if inner_ct == .Alert && uerr == Protocol_Error.User_Canceled {
			eng._useless_records += 1
			continue
		}
		if uerr != nil {
			if uerr == Protocol_Error.Close_Notify {
				eng._rx_closed = true
				return .Error, consumed, nil, Protocol_Error.Close_Notify
			}
			return _engine_rx_fail(eng, uerr, inner_ct != .Alert, consumed)
		}

		#partial switch inner_ct {
		case .Application_Data:
			if len(dec_plain) == 0 {
				eng._useless_records += 1
				continue
			}
			eng._useless_records = 0

			// In the unlikely event that the peer has failed to rekey
			// in a reasonable timeframe, prod them into doing so if
			// possible.
			if intrinsics.unlikely(should_update_connection_secret(&eng._secrets, false)) {
				if eng._last_peer_rekey_gen != aead_state.gen {
					_, _ = sync.atomic_compare_exchange_strong_explicit(&eng._pending_tx_key_update, .None, .Requested, .Release, .Relaxed)
					eng._last_peer_rekey_gen = aead_state.gen
				}
			}
			return .Ok, consumed, dec_plain, nil

		case .Handshake:
			// RFC 8446 §5.4: Handshake records MUST NOT have zero-length content.
			if len(dec_plain) == 0 {
				return _engine_rx_fail(eng, Protocol_Error.Unexpected_Message, true, consumed)
			}
			if len(dec_plain) < 4 {
				return _engine_rx_fail(eng, Protocol_Error.Decode_Error, true, consumed)
			}
			#partial switch Handshake_Type(dec_plain[0]) {
			case .Key_Update:
				if len(dec_plain) != 5 || endian.unchecked_get_unsigned_be(dec_plain[1:], 24) != 1 {
					return _engine_rx_fail(eng, Protocol_Error.Decode_Error, true, consumed)
				}
				switch Key_Update_Request(dec_plain[4]) {
				case .Update_Not_Requested:
				case .Update_Requested:
					// 4.7.3 Ignore iff the send epoch limit will be exceeded
					// (checked on TX before sealing so RX/TX state stays disjoint).
					_, _ = sync.atomic_compare_exchange_strong_explicit(&eng._pending_tx_key_update, .None, .Not_Requested, .Release, .Relaxed)
				case:
					return _engine_rx_fail(eng, Protocol_Error.Illegal_Parameter, true, consumed)
				}
				// Unconditionally update the connection secret, unless
				// it will wrap.  ie: Do not enforce the 128-bit key limit.
				if aead_state.gen + 1 == 0 {
					return _engine_rx_fail(eng, Protocol_Error.General_Error, true, consumed)
				}
				update_connection_secret(&eng._secrets, false)
				continue

			case .New_Session_Ticket:
				// We should not get `new_session_ticket`s for now.
				//
				// 4.7.1
				//  If the client's hello contained a suitable
				//  "psk_key_exchange_modes" extension, the server MAY
				//  send a NewSessionTicket message at any time after it
				//  has received the client Finished message.
				//
				// We do not send said extension, and I interpret the
				// inverse of MAY as MUST NOT, however certain
				// implementations (eg: www.github.com) disagree.
				eng._useless_records += 1
				continue
			}

			return _engine_rx_fail(eng, Protocol_Error.Unexpected_Message, true, consumed)

		case:
			return _engine_rx_fail(eng, Protocol_Error.Unexpected_Message, true, consumed)
		}
	}
}

/*
Encrypts up to one TLS 1.3 `Application_Data` record from `plain` into `out_buf`
(recommended size >= `ENGINE_MAX_ENCRYPT_OUT_SIZE`).

- If a fatal RX alert is queued and `len(plain) == 0`, seals the alert and marks TX closed.
- If a `KeyUpdate` is queued (from peer request or sequence-number threshold), seals it
  first and rotates the TX traffic key before sealing `plain`.
- Passing `plain = nil` flushes any queued control record (`KeyUpdate` or fatal `Alert`)
  without emitting application data.
*/
@(require_results)
engine_encrypt :: proc(
	eng:     ^Engine,
	out_buf: []byte,
	plain:   []byte,
) -> (
	plain_consumed: int,
	wire_written:   int,
	err:            Error,
) {
	if eng == nil || sync.atomic_load_explicit(&eng._tx_closed, .Acquire) {
		return 0, 0, io.Error.Closed
	}

	// Flush any queued fatal alert from RX before normal TX (even after `_phase == .Failed`).
	if sync.atomic_load_explicit(&eng._pending_tx_alert, .Acquire) != 0 {
		if len(plain) > 0 {
			return 0, 0, io.Error.Closed
		}
		if len(out_buf) < TLS_RECORD_HEADER_SIZE + 2 + TLS13_AEAD_OVERHEAD {
			return 0, 0, io.Error.Short_Buffer
		}
		if raw := sync.atomic_exchange_explicit(&eng._pending_tx_alert, 0, .Acquire); raw != 0 {
			alert := Alert_Description(raw - 1)
			payload := [2]byte{u8(alert_to_level(alert)), u8(alert)}
			n := _engine_seal_record(&eng._secrets, out_buf, .Alert, payload[:]) or_return
			sync.atomic_store_explicit(&eng._tx_closed, true, .Release)
			return 0, n, nil
		}
	}

	if sync.atomic_load_explicit(&eng._phase, .Acquire) != .Established {
		return 0, 0, io.Error.Closed
	}

	if sync.atomic_load_explicit(&eng._pending_tx_key_update, .Acquire) != .None {
		if len(out_buf) < ENGINE_MAX_CONTROL_RECORD_SIZE {
			return 0, 0, io.Error.Short_Buffer
		}
		if pending := sync.atomic_exchange_explicit(&eng._pending_tx_key_update, .None, .Acquire); pending != .None {
			if can_update_connection_secret(&eng._secrets, true) {
				req: Key_Update_Request = pending == .Requested ? .Update_Requested : .Update_Not_Requested
				ku := [5]byte{u8(Handshake_Type.Key_Update), 0, 0, 1, u8(req)}
				n := _engine_seal_record(&eng._secrets, out_buf, .Handshake, ku[:]) or_return
				update_connection_secret(&eng._secrets, true)
				wire_written += n
			}
		}
	} else if len(plain) > 0 && intrinsics.unlikely(should_update_connection_secret(&eng._secrets, true)) {
		if len(out_buf) < ENGINE_MAX_CONTROL_RECORD_SIZE {
			return 0, 0, io.Error.Short_Buffer
		}
		ku := [5]byte{u8(Handshake_Type.Key_Update), 0, 0, 1, u8(Key_Update_Request.Update_Not_Requested)}
		n := _engine_seal_record(&eng._secrets, out_buf, .Handshake, ku[:]) or_return
		update_connection_secret(&eng._secrets, true)
		wire_written += n
	}

	if len(plain) == 0 {
		return 0, wire_written, nil
	}

	overhead := TLS_RECORD_HEADER_SIZE + TLS13_AEAD_OVERHEAD
	avail := len(out_buf) - wire_written
	if avail <= overhead {
		if wire_written > 0 {
			// Return the sealed KeyUpdate so the caller flushes it before retrying `plain`.
			return 0, wire_written, nil
		}
		return 0, 0, io.Error.Short_Buffer
	}
	chunk := min(len(plain), min(TLS13_MAX_PAYLOAD_SIZE, avail - overhead))
	n := _engine_seal_record(&eng._secrets, out_buf[wire_written:], .Application_Data, plain[:chunk]) or_return
	wire_written += n
	return chunk, wire_written, nil
}

// Seals a TLS 1.3 `close_notify` alert into `out_buf` (size >= `ENGINE_MAX_CONTROL_RECORD_SIZE`).
// Idempotent: returns `(0, nil)` if not established or already sent.
@(require_results)
engine_close_notify :: proc(
	eng:     ^Engine,
	out_buf: []byte,
) -> (
	wire_written: int,
	err:          Error,
) {
	if eng == nil || sync.atomic_load_explicit(&eng._phase, .Acquire) != .Established || sync.atomic_load_explicit(&eng._tx_closed, .Acquire) {
		return 0, nil
	}
	alert_payload := [2]byte{u8(Alert_Level.Warning), u8(Alert_Description.Close_Notify)}
	wire_written = _engine_seal_record(&eng._secrets, out_buf, .Alert, alert_payload[:]) or_return
	sync.atomic_store_explicit(&eng._tx_closed, true, .Release)
	return wire_written, nil
}

// --- Internal helpers ---

_engine_free_handshake :: proc(eng: ^Engine) {
	hs := eng._handshake
	if hs == nil { return }
	eng._handshake = nil

	clear_ephemeral_keys(&hs.ephemeral_keys)
	clear_handshake_keys(&hs.handshake_keys)
	hash.reset(&hs.running_hash)
	if hs.client_hello_body != nil {
		delete(hs.client_hello_body, eng._allocator)
	}
	if hs.leaf_data != nil {
		x509.destroy(&hs.leaf_cert, eng._allocator)
		delete(hs.leaf_data, eng._allocator)
	}
	delete(hs.msgs_buf)
	free(hs, eng._allocator)
}

_engine_rx_fail :: proc(
	eng:        ^Engine,
	err:        Error,
	send_alert: bool,
	consumed:   int,
) -> (Engine_Status, int, []byte, Error) {
	if send_alert {
		alert := error_to_alert(err)
		_, _ = sync.atomic_compare_exchange_strong_explicit(&eng._pending_tx_alert, 0, u16(alert) + 1, .Release, .Relaxed)
	}
	sync.atomic_store_explicit(&eng._phase, .Failed, .Release)
	return .Error, consumed, nil, err
}

_engine_hs_fail :: proc(
	eng:        ^Engine,
	out_buf:    []byte,
	err:        Error,
	send_alert: bool,
	early:      bool,
	consumed:   int = 0,
) -> (Engine_Status, int, int, Error) {
	return _engine_hs_fail_alert(eng, out_buf, err, send_alert ? error_to_alert(err) : .Close_Notify, early, consumed, send_alert)
}

_engine_hs_fail_alert :: proc(
	eng:        ^Engine,
	out_buf:    []byte,
	err:        Error,
	alert:      Alert_Description,
	early:      bool,
	consumed:   int = 0,
	send_alert: bool = true,
) -> (Engine_Status, int, int, Error) {
	produced := 0
	if send_alert {
		if early {
			if len(out_buf) >= TLS_RECORD_HEADER_SIZE + 2 {
				b: Buffer
				buffer_init(&b, out_buf)
				buffer_unchecked_write_u8(&b, u8(Content_Type.Alert))
				buffer_unchecked_write_u16(&b, TLS12_PROTOCOL_VERSION)
				buffer_unchecked_write_u16(&b, 2)
				buffer_unchecked_write_u8(&b, u8(alert_to_level(alert)))
				buffer_unchecked_write_u8(&b, u8(alert))
				produced = buffer_len(&b)
			}
		} else {
			produced = _engine_try_seal_alert(&eng._secrets, out_buf, alert)
		}
	}
	_engine_free_handshake(eng)
	sync.atomic_store_explicit(&eng._phase, .Failed, .Release)
	return .Error, consumed, produced, err
}

_engine_consume_hs_msg :: proc(hs: ^_Engine_Handshake, n: int) {
	hs.msgs_off += n
	if hs.msgs_off >= len(hs.msgs_buf) {
		clear(&hs.msgs_buf)
		hs.msgs_off = 0
	}
}

@(require_results)
_engine_pull_hs_msg :: proc(
	eng:      ^Engine,
	in_buf:   []byte,
	consumed: ^int,
	out_buf:  []byte,
) -> (
	msg:       []byte,
	need_more: bool,
	alert_len: int,
	err:       Error,
) {
	hs := eng._handshake
	for {
		avail := len(hs.msgs_buf) - hs.msgs_off
		if avail >= 4 {
			cur := hs.msgs_buf[hs.msgs_off:]
			msg_len := int(endian.unchecked_get_unsigned_be(cur[1:], 24))
			total := 4 + msg_len
			if total > MAX_SERVER_RESPONSES_SIZE {
				_, _, alen, ferr := _engine_hs_fail(eng, out_buf, Protocol_Error.Decode_Error, true, false, consumed^)
				return nil, false, alen, ferr
			}
			if avail >= total {
				return cur[:total], false, 0, nil
			}
		}

		ct, payload, rec_consumed, rec_need_more, rerr := _engine_parse_raw_record(in_buf[consumed^:], .Application_Data, true)
		if rec_need_more {
			return nil, true, 0, nil
		}
		record := in_buf[consumed^ : consumed^ + rec_consumed]
		consumed^ += rec_consumed

		// RFC 9846 Section 5:
		//
		//   An implementation may receive an unencrypted record of type
		//   change_cipher_spec consisting of the single byte value 0x01
		//   at any time after the first ClientHello message has been sent
		//   or received and before the peer's Finished message has been
		//   received and MUST simply drop it without further processing.
		if rerr == Protocol_Error.Unexpected_Message && ct == .Change_Cipher_Spec && hs.allow_ccs {
			if len(payload) != 1 {
				_, _, alen, ferr := _engine_hs_fail(eng, out_buf, Protocol_Error.Decode_Error, true, false, consumed^)
				return nil, false, alen, ferr
			}
			if payload[0] != 0x01 {
				_, _, alen, ferr := _engine_hs_fail(eng, out_buf, Protocol_Error.Illegal_Parameter, true, false, consumed^)
				return nil, false, alen, ferr
			}
			hs.allow_ccs = false
			continue
		}

		if rerr != nil {
			_, _, alen, ferr := _engine_hs_fail(eng, out_buf, rerr, true, false, consumed^)
			return nil, false, alen, ferr
		}

		inner_ct, plain, uerr := _engine_unseal_record(&eng._secrets, record)
		if uerr != nil {
			_, _, alen, ferr := _engine_hs_fail(eng, out_buf, uerr, inner_ct != .Alert, false, consumed^)
			return nil, false, alen, ferr
		}
		// RFC 9846 5.4
		//
		//  Implementations MUST NOT send Handshake and Alert records
		//  that have a zero-length TLSInnerPlaintext.content; if such
		//  a message is received, the receiving implementation MUST
		//  terminate the connection with an "unexpected_message" alert.
		if inner_ct != .Handshake || len(plain) == 0 {
			_, _, alen, ferr := _engine_hs_fail(eng, out_buf, Protocol_Error.Unexpected_Message, true, false, consumed^)
			return nil, false, alen, ferr
		}

		// Compact consumed prefix before appending new handshake bytes.
		if hs.msgs_off > 0 {
			rem := len(hs.msgs_buf) - hs.msgs_off
			copy(hs.msgs_buf[:rem], hs.msgs_buf[hs.msgs_off:])
			resize(&hs.msgs_buf, rem)
			hs.msgs_off = 0
		}
		if len(hs.msgs_buf) + len(plain) > MAX_SERVER_RESPONSES_SIZE {
			_, _, alen, ferr := _engine_hs_fail(eng, out_buf, io.Error.Short_Buffer, true, false, consumed^)
			return nil, false, alen, ferr
		}
		if _, aerr := append(&hs.msgs_buf, ..plain); aerr != nil {
			_, _, alen, ferr := _engine_hs_fail(eng, out_buf, aerr, true, false, consumed^)
			return nil, false, alen, ferr
		}
	}
}

@(require_results)
_engine_parse_raw_record :: proc(
	in_buf:      []byte,
	expected_ct: Content_Type,
	protected:   bool,
) -> (
	ct:        Content_Type,
	payload:   []byte,
	consumed:  int,
	need_more: bool,
	err:       Error,
) {
	if len(in_buf) < TLS_RECORD_HEADER_SIZE {
		return .Invalid, nil, 0, true, nil
	}

	ct = Content_Type(in_buf[0])
	#partial switch ct {
	case .Alert, .Change_Cipher_Spec, .Handshake, .Application_Data:
	case:
		return .Invalid, nil, TLS_RECORD_HEADER_SIZE, false, Protocol_Error.Unexpected_Message
	}

	// Ignore the legacy_protocol_version, till we support TLS 1.2,
	// in which case we care about it for the ServerHello.
	length := int(endian.unchecked_get_u16be(in_buf[3:]))
	max_len := protected ? TLS13_MAX_RECORD_SIZE + TLS13_MAX_AEAD_OVERHEAD : TLS13_MAX_RECORD_SIZE
	if length > max_len {
		return .Invalid, nil, TLS_RECORD_HEADER_SIZE, false, Protocol_Error.Record_Overflow
	}

	total := TLS_RECORD_HEADER_SIZE + length
	if len(in_buf) < total {
		return ct, nil, 0, true, nil
	}

	payload  = in_buf[TLS_RECORD_HEADER_SIZE:total]
	consumed = total
	if ct != expected_ct {
		err = Protocol_Error.Unexpected_Message
	}
	return
}

@(require_results)
_engine_unseal_record :: proc(
	secrets: ^Connection_Secrets,
	record:  []byte,
) -> (
	inner_ct: Content_Type,
	plain:    []byte,
	err:      Error,
) {
	aead_state := secrets.is_client ? &secrets.server_aead : &secrets.client_aead

	aad := record[:TLS_RECORD_HEADER_SIZE]
	body := record[TLS_RECORD_HEADER_SIZE:]
	payload_len := len(body) - AEAD_TAG_SIZE
	if payload_len <= 0 {
		return .Invalid, nil, Protocol_Error.Decode_Error
	}

	payload := body[:payload_len]
	tag     := body[payload_len:]

	iv: [AEAD_IV_SIZE]byte
	endian.unchecked_put_u64be(iv[4:], aead_state.seq)
	for v, i in aead_state.iv {
		if i < 4 {
			iv[i] = v
		} else {
			iv[i] ~= v
		}
	}

	if !aead.open(&aead_state.ctx, payload, iv[:], aad, payload, tag) {
		return .Invalid, nil, Protocol_Error.Bad_Record_Mac
	}

	// See if we ran out of secure sequence number space.  This should
	// not happen because we proactively request a re-key well in advance.
	//
	// Note: We do lose a record, but the amount of data transfered
	// needed to hit this point is astronomical.
	if aead_state.seq += 1; aead_state.seq == AEAD_ABORT_SEQ[secrets.aead] {
		return .Invalid, nil, Protocol_Error.Internal_Error
	}

	// RFC 8446 §5.4: the full encoded TLSInnerPlaintext MUST NOT exceed 2^14 + 1 octets.
	if len(payload) > TLS13_MAX_RECORD_SIZE + 1 {
		return .Invalid, nil, Protocol_Error.Record_Overflow
	}

	// Find the actual Content_Type (last non-zero byte in the
	// protected payload), and trim off the padding.
	trimmed := bytes.trim_right(payload, []byte{0x00})
	if len(trimmed) == 0 {
		return .Invalid, nil, Protocol_Error.Bad_Record_Mac
	}

	inner_ct = Content_Type(trimmed[len(trimmed) - 1])
	plain    = trimmed[:len(trimmed) - 1]

	if inner_ct == .Alert {
		if len(plain) == 2 {
			return .Alert, nil, alert_to_error(Alert_Level(plain[0]), Alert_Description(plain[1]))
		}
		return .Invalid, nil, Protocol_Error.Bad_Record_Mac
	}
	return inner_ct, plain, nil
}

@(require_results)
_engine_seal_record :: proc(
	secrets:  ^Connection_Secrets,
	out_buf:  []byte,
	inner_ct: Content_Type,
	payload:  []byte,
) -> (
	wire_len: int,
	err:      Error,
) {
	total := TLS_RECORD_HEADER_SIZE + len(payload) + TLS13_AEAD_OVERHEAD
	if len(out_buf) < total {
		return 0, io.Error.Short_Buffer
	}

	aead_state := secrets.is_client ? &secrets.client_aead : &secrets.server_aead

	out_buf[0] = u8(Content_Type.Application_Data)
	endian.unchecked_put_u16be(out_buf[1:], TLS12_PROTOCOL_VERSION)
	endian.unchecked_put_u16be(out_buf[3:], u16(len(payload) + TLS13_AEAD_OVERHEAD))

	plain_start := TLS_RECORD_HEADER_SIZE
	plain_end   := plain_start + len(payload) + 1
	copy(out_buf[plain_start:], payload)
	out_buf[plain_end - 1] = u8(inner_ct)

	aad   := out_buf[:TLS_RECORD_HEADER_SIZE]
	plain := out_buf[plain_start:plain_end]
	tag   := out_buf[plain_end:total]

	iv: [AEAD_IV_SIZE]byte
	endian.unchecked_put_u64be(iv[4:], aead_state.seq)
	for v, i in aead_state.iv {
		if i < 4 {
			iv[i] = v
		} else {
			iv[i] ~= v
		}
	}

	aead.seal(&aead_state.ctx, plain, tag, iv[:], aad, plain)

	// See if we ran out of secure sequence number space.  This should
	// not happen because we proactively request a re-key well in advance.
	//
	// Note: We do lose a record, but the amount of data transfered
	// needed to hit this point is astronomical.
	if aead_state.seq += 1; aead_state.seq == AEAD_ABORT_SEQ[secrets.aead] {
		return 0, Protocol_Error.Internal_Error
	}
	return total, nil
}

_engine_try_seal_alert :: proc(
	secrets: ^Connection_Secrets,
	out_buf: []byte,
	alert:   Alert_Description,
) -> int {
	if len(out_buf) < TLS_RECORD_HEADER_SIZE + 2 + TLS13_AEAD_OVERHEAD {
		return 0
	}
	payload := [2]byte{u8(alert_to_level(alert)), u8(alert)}
	n, err := _engine_seal_record(secrets, out_buf, .Alert, payload[:])
	if err != nil {
		return 0
	}
	return n
}
