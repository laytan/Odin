package tls

import "base:runtime"
import "core:bytes"
import "core:crypto"
import "core:crypto/cert_store"
import "core:crypto/ecdh"
import "core:crypto/ecdsa"
import "core:crypto/ed25519"
import "core:crypto/hash"
import "core:crypto/mlkem"
import "core:crypto/rsa"
import "core:crypto/x509"
import "core:encoding/endian"
import "core:io"
import "core:net"
import "core:os"
import "core:slice"
import "core:sync"
import "core:sync/chan"
import "core:time"
import "core:thread"

@(private)
MAX_SERVER_RESPONSES_SIZE :: 256 * 1024

// client_handshake performs a TLS handshake given an established
// TCP connection (`net_socket`).  `store` holds the trusted roots;
// nil verifies the server's chain against the operating system's.
//
// Debugging options (that destroy security):
// - unsafe_skip_verify: Omits checking the certificate chain.
// - unsafe_secret_logger: Writes the handshake key material for use
//   with Wireshark and similar tools.
//
// Once this function returns with a non-error result `close` MUST
// be called to free up resources.
@(require_results)
client_handshake :: proc(
	socket:               ^Socket,
	net_socket:           net.TCP_Socket,
	host_name:            string,
	store:                ^cert_store.Store = nil,
	alpn_protocols:       []Alpn_Protocols = nil,
	unsafe_skip_verify:   bool = false,
	unsafe_secret_logger: ^os.File = nil,
	allocator:            runtime.Allocator = context.allocator,
) -> Error {
	if err := net.set_blocking(net_socket, true); err != nil {
		return General_Error.Nonblocking_Socket
	}
	err := _client_handshake(
		socket,
		net_socket,
		host_name,
		store,
		alpn_protocols,
		unsafe_skip_verify,
		unsafe_secret_logger,
		allocator,
	)
	if err != nil {
		engine_destroy(&socket._state.engine)
		delete(socket._state.rx_incoming)
		socket._state.rx_incoming = nil
	}
	return socket_set_error(socket, err)
}

@(require_results, private="file")
_client_handshake :: proc(
	socket:               ^Socket,
	net_socket:           net.TCP_Socket,
	host_name:            string,
	store:                ^cert_store.Store,
	alpn_protocols:       []Alpn_Protocols,
	unsafe_skip_verify:   bool,
	unsafe_secret_logger: ^os.File,
	allocator:            runtime.Allocator,
) -> Error {
	socket.fd = net_socket
	socket.alpn_protocol = .None
	socket._state.allocator = allocator
	socket._state.err = nil
	socket._state.handshaked = false
	socket._state.rx_closed = false
	socket._state.rx_incoming.allocator = allocator

	engine_init_client(
		&socket._state.engine,
		{
			host_name            = host_name,
			store                = store,
			alpn_protocols       = alpn_protocols,
			unsafe_skip_verify   = unsafe_skip_verify,
			unsafe_secret_logger = unsafe_secret_logger,
		},
		allocator,
	) or_return

	out_buf: [ENGINE_MAX_HANDSHAKE_OUT_SIZE]byte = ---
	for {
		status, consumed, produced, herr := engine_handshake(&socket._state.engine, socket._state.rx_incoming[:], out_buf[:])
		_compact_incoming(&socket._state.rx_incoming, consumed)

		switch status {
		case .Ok:
			if produced > 0 {
				_socket_send_all(net_socket, out_buf[:produced]) or_return
			}
			socket.cipher_suite = socket._state.engine.cipher_suite
			socket.alpn_protocol = socket._state.engine.alpn_protocol
		case .Want_Write:
			_socket_send_all(net_socket, out_buf[:produced]) or_return
			continue
		case .Want_Read:
			_socket_recv_into(net_socket, &socket._state.rx_incoming) or_return
			continue
		case .Error:
			if produced > 0 {
				_ = _socket_send_all(net_socket, out_buf[:produced])
			}
			return herr
		}
		break
	}

	// Initialize and start the workers.
	err: Error
	socket._state.tx_chan = chan.create(chan.Chan(Worker_Req), 3, allocator) or_return
	if socket._state.tx_resp_chan, err = chan.create(chan.Chan(Worker_Resp), allocator); err != nil {
		chan.destroy(socket._state.tx_chan)
		return err
	}
	if socket._state.rx_chan, err = chan.create(chan.Chan(Worker_Req), allocator); err != nil {
		chan.destroy(socket._state.tx_chan)
		chan.destroy(socket._state.tx_resp_chan)
		return err
	}
	if socket._state.rx_resp_chan, err = chan.create(chan.Chan(Worker_Resp), allocator); err != nil {
		chan.destroy(socket._state.tx_chan)
		chan.destroy(socket._state.tx_resp_chan)
		chan.destroy(socket._state.rx_chan)
		return err
	}
	sync.wait_group_add(&socket._state.done, 2)
	socket._state.workers[0] = thread.create_and_start_with_poly_data(socket, worker_sender)
	socket._state.workers[1] = thread.create_and_start_with_poly_data(socket, worker_receiver)
	if socket._state.workers[0] == nil || socket._state.workers[1] == nil {
		chan.close(socket._state.tx_chan)
		chan.close(socket._state.rx_chan)
		destroy_workers(socket)
		destroy_channels(socket)
		socket._state.done = {}
		return runtime.Allocator_Error.Out_Of_Memory
	}
	socket._state.handshaked = true

	return nil
}

@(private, require_results)
build_client_hello :: proc(
	buf:            ^Buffer,
	ephemeral_keys: ^Ephemeral_Keys,
	cipher_suites:  []Cipher_Suite,
	host_name:      string,
	alpn_protocols: []Alpn_Protocols,
) -> (client_random: []byte, session_id: []byte, err: Error) {
	// Size of a X25519MLKEM768 key is maximum needed for now,
	// and all values are public so there is no need to sanitize.
	scratch: [32+1184]byte = ---

	cipher_suites_u16 := slice.reinterpret([]u16, cipher_suites)

	// Outer TLSPlaintext
	//
	// RFC 9846 5.1
	//
	//   To maximize backward compatibility, a record containing an
	//   initial ClientHello SHOULD have version 0x0301 (reflecting
	//   TLS 1.0) and a record containing a second ClientHello or a
	//   ServerHello MUST have version 0x0303 (reflecting TLS 1.2).
	buffer_write_u8(buf, u8(Content_Type.Handshake)) or_return
	buffer_write_u16(buf, TLS10_PROTOCOL_VERSION) or_return
	tls_plaintext_len_off := buffer_len(buf)
	buffer_write_u16(buf, 0) or_return // Filled in later

	// ClientHello
	buffer_write_u8(buf, u8(Handshake_Type.Client_Hello)) or_return
	client_hello_len_off := buffer_len(buf)
	buffer_write_u24(buf, 0) or_return // Filled in later
	buffer_write_u16(buf, TLS12_PROTOCOL_VERSION) or_return

	r := scratch[:RANDOM_SIZE + LEGACY_SESSION_ID_SIZE] // random/session_id
	crypto.rand_bytes(r)
	client_random_off := buffer_len(buf)
	buffer_write_bytes(buf, r[:RANDOM_SIZE]) or_return // random
	session_id_off := buffer_len(buf) + 1 // Skip the length
	buffer_write_opaque_bytes(buf, r[RANDOM_SIZE:], 1) or_return // legacy_session_id
	buffer_write_opaque_u16s(buf, cipher_suites_u16, 2) or_return
	buffer_write_opaque_bytes(buf, []byte{0}, 1) or_return // legacy_compression_methods

	// ClientHello - Extensions
	extensions_len_off := buffer_len(buf)
	buffer_write_u16(buf, 0) or_return // Filled in later

	// supported_versions
	buffer_write_u16(buf, u16(Extension_Type.Supported_Versions)) or_return
	buffer_write_u16(buf, 1 + 2) or_return // Length
	buffer_write_opaque_u16s(buf, []u16{TLS13_PROTOCOL_VERSION}, 1) or_return

	// If we were to support early data/0-rtt/PSK modes etc, we would
	// need to implement:
	//
	//  - session_ticket
	//  - post_handshake_auth
	//  - psk_key_exchange_modes
	//
	// If we ever get to the point where we do NOT send a key_share for
	// every single supported group, we need to implement:
	//
	//  - cookie (Mandatory 4.3.2)
	//
	// Until then, we never will receive a cookie from the server since
	// this will only happen as part of a HelloRetryRequest, and we send
	// an exhaustive list of key_share(s), and no early data.
	//
	// Nice to haves:
	//  - record_size_limit
	//  - compress_certificate

	// server_name
	if len(host_name) != 0 {
		// SNI was well intentioned and supports multiple names, but
		// more than one is NEVER used in practice.
		buffer_write_u16(buf, u16(Extension_Type.Server_Name)) or_return
		host := transmute([]byte)host_name
		l := len(host)
		if 2 + 1 + 2 + l > int(max(u16)) {
			return nil, nil, io.Error.Short_Buffer
		}
		buffer_write_u16(buf, 2 + 1 + 2 + u16(l)) or_return
		buffer_write_u16(buf, 1 + 2 + u16(l)) or_return
		buffer_write_u8(buf, u8(Name_Type.Host_Name)) or_return
		buffer_write_opaque_bytes(buf, host, 2) or_return
	}

	// signature_algorithms
	{
		buffer_write_u16(buf, u16(Extension_Type.Signature_Algorithms)) or_return
		signature_algorithms := slice.reinterpret([]u16, SIGNATURE_SCHEMES)
		l := len(signature_algorithms) * 2
		if 2 + 2 + l > int(max(u16)) {
			return nil, nil, io.Error.Short_Buffer
		}
		buffer_write_u16(buf, 2 + u16(l)) or_return
		buffer_write_opaque_u16s(buf, signature_algorithms, 2) or_return
	}

	// supported_groups
	{
		buffer_write_u16(buf, u16(Extension_Type.Supported_Groups)) or_return
		supported_groups := slice.reinterpret([]u16, ephemeral_keys.supported_groups)
		l := len(supported_groups) * 2
		if 2 + 2 + l > int(max(u16)) {
			return nil, nil, io.Error.Short_Buffer
		}
		buffer_write_u16(buf, 2 + u16(l)) or_return
		buffer_write_opaque_u16s(buf, supported_groups, 2) or_return
	}

	// key_share (TLS 1.3)
	{
		buffer_write_u16(buf, u16(Extension_Type.Key_Share)) or_return
		ext_len_off := buffer_len(buf)
		buffer_write_u16(buf, 0) or_return // Length (fill in later)
		buffer_write_u16(buf, 0) or_return // Fill in later

		for group in ephemeral_keys.supported_groups {
			#partial switch group {
			case .X25519MLKEM768:
				buffer_write_u16(buf, u16(Named_Group.X25519MLKEM768)) or_return
				mlkem.decapsulation_key_encaps_bytes(&ephemeral_keys.pqt_x25519mlkem768_decaps, scratch[:1184])
				ecdh.private_key_public_bytes(&ephemeral_keys.pqt_x25519_priv, scratch[1184:])
				buffer_write_opaque_bytes(buf, scratch[:], 2) or_return
			case .X25519:
				buffer_write_u16(buf, u16(Named_Group.X25519)) or_return
				ecdh.private_key_public_bytes(&ephemeral_keys.x25519_priv, scratch[:32])
				buffer_write_opaque_bytes(buf, scratch[:32], 2) or_return
			case .X448:
				buffer_write_u16(buf, u16(Named_Group.X448)) or_return
				ecdh.private_key_public_bytes(&ephemeral_keys.x448_priv, scratch[:56])
				buffer_write_opaque_bytes(buf, scratch[:56], 2) or_return
			case .Secp256r1:
				buffer_write_u16(buf, u16(Named_Group.Secp256r1)) or_return
				ecdh.private_key_public_bytes(&ephemeral_keys.secp256r1_priv, scratch[:65])
				buffer_write_opaque_bytes(buf, scratch[:65], 2) or_return
			case .Secp384r1:
				buffer_write_u16(buf, u16(Named_Group.Secp384r1)) or_return
				ecdh.private_key_public_bytes(&ephemeral_keys.secp384r1_priv, scratch[:97])
				buffer_write_opaque_bytes(buf, scratch[:97], 2) or_return
			}
		}

		// Fill in the lengths
		off := buffer_len(buf)
		endian.unchecked_put_u16be(
			buffer_bytes_at(buf, ext_len_off),
			u16(off - (ext_len_off + 2)),
		)
		endian.unchecked_put_u16be(
			buffer_bytes_at(buf, ext_len_off + 2),
			u16(off - (ext_len_off + 2 + 2)),
		)
	}

	// application_layer_protocol_negotiation
	if len(alpn_protocols) != 0 {
		buffer_write_u16(buf, u16(Extension_Type.Application_Layer_Protocol_Negotiation)) or_return
		ext_len_off := buffer_len(buf)
		buffer_write_u16(buf, 0) or_return // Length (fill in later)
		buffer_write_u16(buf, 0) or_return // Fill in later

		for id in alpn_protocols {
			s := ALPN_STRINGS[id]
			if len(s) == 0 || len(s) > int(max(u8)) {
				return nil, nil, io.Error.Short_Buffer
			}
			buffer_write_opaque_bytes(buf, transmute([]byte)s, 1) or_return
		}

		// Fill in the lengths
		off := buffer_len(buf)
		endian.unchecked_put_u16be(
			buffer_bytes_at(buf, ext_len_off),
			u16(off - (ext_len_off + 2)),
		)
		endian.unchecked_put_u16be(
			buffer_bytes_at(buf, ext_len_off + 2),
			u16(off - (ext_len_off + 2 + 2)),
		)
	}

	// TLS 1.2 backward compatibility.
	{
		// renegotiation_info
		buffer_write_u16(buf, u16(Extension_Type.Renegotiaton_Info)) or_return
		buffer_write_u16(buf, 1) or_return // Length
		buffer_write_u8(buf, 0) or_return

		// ec_point_formats
		buffer_write_u16(buf, u16(Extension_Type.Ec_Point_Formats)) or_return
		buffer_write_u16(buf, 2) or_return // Length
		buffer_write_opaque_bytes(buf, []byte{0}, 1) or_return
	}

	// Fill in the length fields
	off := buffer_len(buf)
	endian.unchecked_put_u16be(
		buffer_bytes_at(buf, tls_plaintext_len_off),
		u16(off - (tls_plaintext_len_off + 2)),
	)
	endian.unchecked_put_unsigned_be(
		buffer_bytes_at(buf, client_hello_len_off),
		u64(off - (client_hello_len_off + 3)),
		24,
	)
	endian.unchecked_put_u16be(
		buffer_bytes_at(buf, extensions_len_off),
		u16(off - (extensions_len_off + 2)),
	)

	// Note: Some implementations supposedly choke on ClientHellos
	// that have a length in the range [256, 512) (RFC 7685), which
	// would require padding for compatibility.  However, this will
	// NEVER generate such a ClientHello due to the inclusion of a
	// PQ/T key share.

	return buffer_bytes_at(buf, client_random_off)[:RANDOM_SIZE], buffer_bytes_at(buf, session_id_off)[:LEGACY_SESSION_ID_SIZE], nil
}

@(private, require_results)
parse_server_hello :: proc(
	server_hello_msg:     []byte,
	secrets:              ^Connection_Secrets,
	handshake_keys:       ^Handshake_Keys,
	ephemeral_keys:       ^Ephemeral_Keys,
	running_hash:         ^hash.Context,
	client_hello_body:    []byte,
	client_session_id:    []byte,
	client_random:        []byte,
	cipher_suites:        []Cipher_Suite,
	unsafe_secret_logger: ^os.File,
	allocator:            runtime.Allocator,
) -> (cipher_suite: Cipher_Suite, err: Error) {
	if len(server_hello_msg) < 4 {
		return {}, Protocol_Error.Decode_Error
	}
	record_buf: Buffer
	buffer_init(&record_buf, server_hello_msg[4:], true)

	// Ensure we have up to the extensions length field.
	if buffer_unread_len(&record_buf) < 2 + RANDOM_SIZE + 1 + LEGACY_SESSION_ID_SIZE + 2 + 1 + 2 {
		return {}, Protocol_Error.Decode_Error
	}

	// Check `protocol_version`.
	if buffer_unchecked_read_u16(&record_buf) != TLS12_PROTOCOL_VERSION {
		return {}, Protocol_Error.Protocol_Version
	}

	// Check `random` to see if it is a HelloRetryRequest,
	// which we should never get.
	//
	// Once we support TLS 1.2, the last 8-bytes must be
	// `44 4F 57 4E 47 52 44 01`, if the server decides to negotiate
	// TLS 1.2, though this is a TLS 1.3-ism, so should NEVER happen.
	tmp: [RANDOM_SIZE]byte = ---
	buffer_unchecked_read_bytes(&record_buf, tmp[:])
	if bytes.equal(tmp[:], HELLO_RETRY_REQUEST_RANDOM) {
		return {}, Protocol_Error.Unexpected_Message
	}

	// Check `legacy_session_id_echo`.
	session_id_len := buffer_unchecked_read_u8(&record_buf)
	if session_id_len != LEGACY_SESSION_ID_SIZE {
		return {}, Protocol_Error.Illegal_Parameter
	}
	buffer_unchecked_read_bytes(&record_buf, tmp[:])
	if !bytes.equal(client_session_id, tmp[:]) {
		return {}, Protocol_Error.Illegal_Parameter
	}

	// Parse `cipher_suite`.
	cipher_suite = Cipher_Suite(buffer_unchecked_read_u16(&record_buf))
	if _, ok := slice.linear_search(cipher_suites, cipher_suite); !ok {
		return {}, Protocol_Error.Illegal_Parameter
	}
	aead_algo := CIPHER_SUITE_AEAD[cipher_suite]

	// Check legacy_compression_method.
	if buffer_unchecked_read_u8(&record_buf) != 0 {
		return {}, Protocol_Error.Illegal_Parameter
	}

	// Start up the transcript hash and key derivation.
	hash_algo := CIPHER_SUITE_HASH[cipher_suite]
	hash.init(running_hash, hash_algo)
	hash.update(running_hash, client_hello_body)
	hash.update(running_hash, server_hello_msg)

	init_handshake_keys(handshake_keys, hash_algo)

	// Parse the extensions.
	//
	// TLS 1.3 allowed extensions:
	//  - pre_shared_key (For now send `unsupported_extension`)
	//  - supported_versions (mandatory)
	//  - key_share (mandatory)
	//
	// Send `unsupported_extension` for anything else.
	extensions_len := int(buffer_unchecked_read_u16(&record_buf))
	if buffer_unread_len(&record_buf) != extensions_len {
		return {}, Protocol_Error.Decode_Error
	}

	got_version, got_key_share: bool
	named_group: Named_Group
	key_share_bytes: []byte
	is_tls13: bool
extension_loop:
	for l := buffer_unread_len(&record_buf); l >= 4; l = buffer_unread_len(&record_buf) {
		// None of the buffer_read calls here can fail because we
		// at least have the extension type/length, and explicitly
		// check the data length.
		extension_type := Extension_Type(buffer_unchecked_read_u16(&record_buf))
		extension_data: []byte
		if extension_data, err = buffer_read_opaque_bytes(&record_buf, 2); err != nil {
			return {}, Protocol_Error.Decode_Error
		}

		// Now we work off extension_data, so we can send alerts.
		#partial switch extension_type {
		case .Supported_Versions:
			if got_version {
				return {}, Protocol_Error.Illegal_Parameter
			}
			got_version = true

			if len(extension_data) != 2 {
				return {}, Protocol_Error.Decode_Error
			}
			is_tls13 = endian.unchecked_get_u16be(extension_data) == TLS13_PROTOCOL_VERSION
		case .Key_Share:
			if got_key_share {
				return {}, Protocol_Error.Illegal_Parameter
			}
			got_key_share = true

			if len(extension_data) < 4 {
				return {}, Protocol_Error.Decode_Error
			}
			named_group = Named_Group(endian.unchecked_get_u16be(extension_data))
			kex_len := int(endian.unchecked_get_u16be(extension_data[2:]))
			key_share_bytes = extension_data[4:]
			if kex_len != len(key_share_bytes) {
				return {}, Protocol_Error.Decode_Error
			}
		case .Pre_Shared_Key:
			// Unsupported for now, and we treat as an error because
			// we do not negotiate for it.
			fallthrough
		case:
			return {}, Protocol_Error.Unsupported_Extension
		}
	}

	// Send alerts:
	//  - `illegal_parameter` if not TLS 1.3.
	//  - `missing_extension` if no `key_share`.
	//  - `decode_error` for trailing garbage.
	if !is_tls13 {
		return {}, Protocol_Error.Illegal_Parameter
	}
	if !got_key_share {
		return {}, Protocol_Error.Missing_Extension
	}
	if buffer_unread_len(&record_buf) != 0 {
		return {}, Protocol_Error.Decode_Error
	}

	// Key schedule:
	//  - Do the DH, update the handshake_secret.
	//  - Compute the current transcript hash.
	//  - Derive the handshake_traffic_secrets.
	//  - Derive the AEAD keys/IVs.
	if !update_handshake_keys_ephemeral(handshake_keys, ephemeral_keys, named_group, key_share_bytes) {
		return {}, Protocol_Error.General_Error
	}
	clear_ephemeral_keys(ephemeral_keys)

	init_connection_secrets(secrets, handshake_keys, running_hash, aead_algo, true, allocator, client_random, unsafe_secret_logger)

	return cipher_suite, nil
}

@(private, require_results)
parse_encrypted_extensions :: proc(
	msg_body:       []byte,
	sni_host:       string,
	alpn_protocols: []Alpn_Protocols,
) -> (alpn_protocol: Alpn_Protocols, err: Error) {
	// Parse the extensions.
	//
	// TLS 1.3 allowed extensions, based on ClientHello:
	//  - application_layer_protocol_negotiation
	//  - server_name
	//
	// Send `illegal_parameter` for anything else.
	msg_buf: Buffer
	buffer_init(&msg_buf, msg_body, true)

	// Check `extensions_length`.
	l := buffer_unread_len(&msg_buf)
	if l < 2 || l - 2 != int(buffer_unchecked_read_u16(&msg_buf)) {
		return .None, Protocol_Error.Decode_Error
	}

	got_sni, got_supported_groups: bool
	for l = buffer_unread_len(&msg_buf); l >= 4; l = buffer_unread_len(&msg_buf) {
		// None of the buffer_read calls here can fail because we
		// at least have the extension type/length, and explicitly
		// check the data length.
		extension_type := Extension_Type(buffer_unchecked_read_u16(&msg_buf))
		extension_data, derr := buffer_read_opaque_bytes(&msg_buf, 2)
		if derr != nil {
			return .None, Protocol_Error.Decode_Error
		}

		// Now we work off extension_data, so we can send alerts.
		#partial switch extension_type {
		case .Server_Name:
			// RFC 6066 3.
			//
			//  In this event, the server SHALL include an
			//  extension of type "server_name" in the (extended)
			//  server hello.  The "extension_data" field of this
			//  extension SHALL be empty.
			if got_sni || len(sni_host) == 0 || len(extension_data) != 0 {
				return .None, Protocol_Error.Illegal_Parameter
			}
			got_sni = true
		case .Application_Layer_Protocol_Negotiation:
			ext_len := len(extension_data)
			if ext_len < 3 || len(alpn_protocols) == 0 {
				return .None, Protocol_Error.Decode_Error
			}
			if alpn_protocol != .None {
				return .None, Protocol_Error.Illegal_Parameter
			}
			alpn_ext_len := int(endian.unchecked_get_u16be(extension_data))
			extension_data = extension_data[2:]
			if len(extension_data) != alpn_ext_len {
				return .None, Protocol_Error.Decode_Error
			}

			proto_len := int(extension_data[0])
			extension_data = extension_data[1:]
			if len(extension_data) != proto_len {
				return .None, Protocol_Error.Decode_Error
			}
			proto_string := transmute(string)(extension_data)
			for candidate in alpn_protocols {
				if proto_string == ALPN_STRINGS[candidate] {
					alpn_protocol = candidate
					break
				}
			}
			if alpn_protocol == .None {
				return .None, Protocol_Error.Illegal_Parameter
			}
		case .Supported_Groups:
			// RFC 9846 4.7.3.
			//
			//   As of TLS 1.3, servers are permitted to send the
			//   "supported_groups" extension to the client. Clients
			//   MUST NOT act upon any information found in
			//   "supported_groups" prior to successful completion
			//   of the handshake but MAY use the information learned
			//   from a successfully completed handshake to change
			//   what groups they use in their "key_share" extension
			//   in subsequent connections.
			if got_supported_groups {
				return .None, Protocol_Error.Illegal_Parameter
			}
			if len(extension_data) <= 4 || len(extension_data) % 2 != 0 {
				// We reject `4` as a length because by definition,
				// there must be at least one entry.
				return .None, Protocol_Error.Decode_Error
			}
			groups_len := int(endian.unchecked_get_u16be(extension_data))
			if groups_len != len(extension_data) - 2 {
				return .None, Protocol_Error.Decode_Error
			}
			got_supported_groups = true
		case:
			return .None, Protocol_Error.Illegal_Parameter
		}
	}
	if buffer_unread_len(&msg_buf) != 0 {
		return .None, Protocol_Error.Decode_Error
	}
	return alpn_protocol, nil
}

@(private, require_results)
verify_certificate_verify :: proc(
	msg_body:     []byte,
	leaf_cert:    ^x509.Certificate,
	running_hash: ^hash.Context,
) -> (alert: Alert_Description, err: Error) {
	msg_buf: Buffer
	buffer_init(&msg_buf, msg_body, true)
	if buffer_unread_len(&msg_buf) < 4 {
		return .Decode_Error, Protocol_Error.Decode_Error
	}
	sig_algo := Signature_Scheme(buffer_unchecked_read_u16(&msg_buf))
	sig_len := int(buffer_unchecked_read_u16(&msg_buf))
	if sig_len != buffer_unread_len(&msg_buf) {
		return .Decrypt_Error, Protocol_Error.Decode_Error
	}
	hash_algo := signature_scheme_hash(sig_algo)
	if sig_algo == nil || (hash_algo == .Invalid && sig_algo != .Ed25519) {
		return .Decrypt_Error, Protocol_Error.Decrypt_Error
	}
	sig := buffer_unread_bytes(&msg_buf)

	transcript_hash_buf: [hash.MAX_DIGEST_SIZE]byte = ---
	transcript_hash := transcript_hash_buf[:hash.digest_size(running_hash)]
	hash.final(running_hash, transcript_hash, true)

	MSG_MAX_LEN :: len(CERTIFICATE_VERIFY_PREFIX) + len(SERVER_CERTIFICATE_VERIFY_PREFIX) + hash.MAX_DIGEST_SIZE
	sig_msg: [dynamic; MSG_MAX_LEN]byte
	append(&sig_msg, ..CERTIFICATE_VERIFY_PREFIX[:])
	append(&sig_msg, ..SERVER_CERTIFICATE_VERIFY_PREFIX[:])
	append(&sig_msg, ..transcript_hash)

	pk_type := signature_scheme_to_x509_public_key(sig_algo)
	if pk_type != leaf_cert.public_key_algorithm {
		return .Decrypt_Error, Protocol_Error.Decrypt_Error
	}

	// Verify the signature from the key from the certificate.
	sig_ok: bool
	#partial switch pk_type {
	case .RSA:
		cert_pk: rsa.Public_Key
		if !rsa.public_key_set_bytes(&cert_pk, leaf_cert.rsa_n, leaf_cert.rsa_e) {
			break
		}
		#partial switch sig_algo {
		case .Rsa_Pkcs1_Sha256, .Rsa_Pkcs1_Sha384, .Rsa_Pkcs1_Sha512:
			sig_ok = rsa.verify_pkcs1(&cert_pk, hash_algo, sig_msg[:], sig)
		case:
			// TODO:
			//  - RSASSA-PSS PSS: If the corresponding public key's
			//    parameters are present, then the parameters in the
			//    signature MUST be identical to those in the public
			//    key.
			salt_len := hash.DIGEST_SIZES[hash_algo]
			sig_ok = rsa.verify_pss(&cert_pk, hash_algo, salt_len, sig_msg[:], sig)
		}
	case .ECDSA_P256, .ECDSA_P384:
		cert_pk: ecdsa.Public_Key
		cert_curve: ecdsa.Curve = pk_type == .ECDSA_P256 ? .SECP256R1 : .SECP384R1
		if !ecdsa.public_key_set_bytes(&cert_pk, cert_curve, leaf_cert.ec_point) {
			break
		}
		sig_ok = ecdsa.verify_asn1(&cert_pk, hash_algo, sig_msg[:], sig)
	case .Ed25519:
		cert_pk: ed25519.Public_Key
		if !ed25519.public_key_set_bytes(&cert_pk, leaf_cert.ec_point) {
			break
		}
		sig_ok = ed25519.verify(&cert_pk, sig_msg[:], sig)
	case:
	}
	if !sig_ok {
		return .Decrypt_Error, Protocol_Error.Decrypt_Error
	}
	return .Close_Notify, nil
}

@(private, require_results)
parse_certificate_request :: proc(buf: ^Buffer) -> (ctx: []byte, err: Error) {
	ctx = buffer_read_opaque_bytes(buf, 1) or_return

	// Parse extensions.
	extensions_len := int(buffer_read_u16(buf) or_return)
	if buffer_unread_len(buf) != extensions_len {
		return nil, Protocol_Error.Decode_Error
	}

	// TLS 1.3 allowed extensions:
	//  - signature_algorithms (mandatory)
	//  - status_request
	//  - compress_certificate
	//  - delegated_credential
	//  - certificate_authorities
	//  - oid_filters
	//  - signature_algorithms_cert
	//  - transparancy_info
	//
	// TODO: Enforce that there is at most one of each of the
	// ignored extensions.
	got_signature_algorithms: bool
	got_duplicate_unsupported: bool
	unsupported_extensions: bit_set[0..<7]
extension_loop:
	for l := buffer_unread_len(buf); l >= 4; l = buffer_unread_len(buf) {
		// None of the buffer_read calls here can fail because we
		// at least have the extension type/length, and explicitly
		// check the data length.
		extension_type := Extension_Type(buffer_unchecked_read_u16(buf))
		extension_data := buffer_read_opaque_bytes(buf, 2) or_return
		extension_len := len(extension_data)

		if is_certificate_forbidden_extension(extension_type) {
			return nil, Protocol_Error.Unsupported_Extension
		}

		// Now we work off extension_data, so we can send alerts.
		#partial switch extension_type {
		case .Signature_Algorithms:
			if got_signature_algorithms {
				got_signature_algorithms = false
				break extension_loop
			}
			got_signature_algorithms = true
			if extension_len % 2 != 0 || extension_len < 4 {
				return nil, Protocol_Error.Decode_Error
			}
			if int(endian.unchecked_get_u16be(extension_data)) != extension_len - 2 {
				return nil, Protocol_Error.Decode_Error
			}
			// TODO: When we actually support client certificate auth,
			// save the supported signature algorithms.
		case .Status_Request:
			if 0 in unsupported_extensions {
				got_duplicate_unsupported = true
				break extension_loop
			}
			unsupported_extensions += {0}
		case .Compress_Certificate:
			if 1 in unsupported_extensions {
				got_duplicate_unsupported = true
				break extension_loop
			}
			unsupported_extensions += {1}
		case .Delegated_Credential:
			if 2 in unsupported_extensions {
				got_duplicate_unsupported = true
				break extension_loop
			}
			unsupported_extensions += {2}
		case .Certificate_Authorities:
			if 3 in unsupported_extensions {
				got_duplicate_unsupported = true
				break extension_loop
			}
			unsupported_extensions += {3}
		case .Oid_Filters:
			if 4 in unsupported_extensions {
				got_duplicate_unsupported = true
				break extension_loop
			}
			unsupported_extensions += {4}
		case .Signature_Algorithms_Cert:
			if 5 in unsupported_extensions {
				got_duplicate_unsupported = true
				break extension_loop
			}
			unsupported_extensions += {5}
		case .Transparency_Info:
			if 6 in unsupported_extensions {
				got_duplicate_unsupported = true
				break extension_loop
			}
			unsupported_extensions += {6}
		case:
			// Ignore unsupported extensions.
		}
	}
	if !got_signature_algorithms {
		return nil, Protocol_Error.Missing_Extension
	}
	if got_duplicate_unsupported {
		return nil, Protocol_Error.Illegal_Parameter
	}
	if buffer_unread_len(buf) != 0 {
		return nil, Protocol_Error.Decode_Error
	}

	return
}

@(private, require_results)
parse_certificate :: proc(
	buf:                ^Buffer,
	host_name:          string,
	store:              ^cert_store.Store,
	unsafe_skip_verify: bool,
	allocator:          runtime.Allocator,
) -> (leaf: x509.Certificate, leaf_data: []byte, err: Error) {
	// `certificate_request_context`
	if (buffer_read_u8(buf) or_return) != 0 {
		return {}, nil, Protocol_Error.Illegal_Parameter
	}

	certificates_len := buffer_read_u24(buf) or_return
	if certificates_len != buffer_unread_len(buf) {
		return {}, nil, io.Error.Unexpected_EOF
	}

	free_chain := proc(
		chain:     [dynamic]^x509.Certificate,
		allocator: runtime.Allocator,
	) {
		for cert in chain {
			x509.destroy(cert, allocator)
			free(cert, allocator)
		}
		delete(chain)
	}
	cert_chain := make([dynamic]^x509.Certificate, allocator)
	defer free_chain(cert_chain, allocator)

	// Parse the certificates.
	n: int
	for buffer_unread_len(buf) > 0 {
		cert_der := buffer_read_opaque_bytes(buf, 3) or_return
		ext_len := buffer_read_u16(buf) or_return
		if ext_len != 0 { // We negotiate no extensions.
			return leaf, leaf_data, Protocol_Error.Illegal_Parameter
		}

		cert_err: x509.Error
		switch n {
		case 0:
			// We clone the certificate DER because the Certificate
			// relies on the raw DER out-living it, and we need it
			// later for CertificateVerify.
			leaf_data = bytes.clone_safe(cert_der, allocator) or_return
			leaf, cert_err = x509.parse(leaf_data, allocator)
		case:
			cert := new(x509.Certificate, allocator) or_return
			cert^, cert_err = x509.parse(cert_der, allocator)
			if cert_err == nil {
				append(&cert_chain, cert) or_return
			} else {
				free(cert, allocator)
			}
		}
		if cert_err != nil {
			return leaf, leaf_data, Protocol_Error.Bad_Certificate
		}

		n += 1
	}
	if n == 0 {
		// No certificates were found.
		return leaf, leaf_data, Protocol_Error.Illegal_Parameter
	}

	if unsafe_skip_verify {
		return
	}

	// Validate the cert chain.
	if cert_err := cert_store.verify(store, &leaf, cert_chain[:], host_name, time.now(), allocator); cert_err != nil {
		alert: Alert_Description
		#partial switch cert_err {
		case .Signature_Invalid, .Unsupported_Algorithm, .Not_Yet_Valid, .Expired:
			alert = .Certificate_Expired
		case .Unknown_Authority:
			alert = .Unknown_Ca
		case .Unhandled_Critical_Extension, .Incompatible_Usage:
			alert = .Certificate_Unknown
		case:
			alert = .Bad_Certificate
		}

		return leaf, leaf_data, alert_to_error(.Fatal, alert)
	}

	return
}
