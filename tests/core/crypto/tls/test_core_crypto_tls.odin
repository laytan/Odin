package test_core_crypto_tls

import "core:crypto/tls"
import "core:io"
import "core:strings"
import "core:testing"

@(test)
test_engine_zero_init_and_validation :: proc(t: ^testing.T) {
	// Zero-initialized Engine is safe to destroy and rejects operations cleanly.
	eng: tls.Engine
	testing.expect(t, !tls.engine_needs_tx_flush(&eng))

	out: [tls.ENGINE_MAX_HANDSHAKE_OUT_SIZE]byte
	st, _, _, err := tls.engine_handshake(&eng, nil, out[:])
	testing.expect_value(t, st, tls.Engine_Status.Error)
	testing.expect_value(t, err, tls.Error(io.Error.Closed))

	dst, _, _, derr := tls.engine_decrypt(&eng, nil)
	testing.expect_value(t, dst, tls.Engine_Status.Error)
	testing.expect_value(t, derr, tls.Error(io.Error.Closed))

	_, _, eerr := tls.engine_encrypt(&eng, out[:], transmute([]byte)string("hi"))
	testing.expect_value(t, eerr, tls.Error(io.Error.Closed))

	cn_n, cn_err := tls.engine_close_notify(&eng, out[:])
	testing.expect_value(t, cn_n, 0)
	testing.expect_value(t, cn_err, nil)

	tls.engine_destroy(&eng)
	tls.engine_destroy(&eng) // Double destroy is safe.

	// Hostname exceeding SNI limit is rejected cleanly with zero leaks.
	long_host := strings.repeat("a", tls.SNI_MAX_HOSTNAME_SIZE + 1)
	defer delete(long_host)
	testing.expect_value(t, tls.engine_init_client(&eng, {host_name = long_host}), tls.Error(tls.General_Error.Invalid_SNI_Hostname))

	// Re-initializing an already-initialized Engine cleans up prior state without leaking.
	testing.expect_value(t, tls.engine_init_client(&eng, {host_name = "first.example"}), nil)
	st, _, _, err = tls.engine_handshake(&eng, nil, out[:])
	testing.expect_value(t, st, tls.Engine_Status.Want_Write)
	testing.expect_value(t, err, nil)
	testing.expect_value(t, tls.engine_init_client(&eng, {host_name = "second.example"}), nil)
	tls.engine_destroy(&eng)
}

@(test)
test_engine_client_hello_and_early_alerts :: proc(t: ^testing.T) {
	// 1. Peer sends cleartext fatal Handshake_Failure alert in response to ClientHello.
	{
		eng: tls.Engine
		testing.expect_value(t, tls.engine_init_client(&eng, {host_name = "example.com"}), nil)
		defer tls.engine_destroy(&eng)

		out: [tls.ENGINE_MAX_HANDSHAKE_OUT_SIZE]byte
		st, consumed, produced, err := tls.engine_handshake(&eng, nil, out[:])
		testing.expect_value(t, st, tls.Engine_Status.Want_Write)
		testing.expect_value(t, consumed, 0)
		testing.expect(t, produced > 100)
		testing.expect_value(t, err, nil)
		// Outer TLSPlaintext header: Handshake(22), legacy version 0x0301.
		testing.expect_value(t, out[0], u8(22))
		testing.expect_value(t, out[1], u8(0x03))
		testing.expect_value(t, out[2], u8(0x01))

		// Partial record returns Want_Read without consuming bytes.
		partial := [3]byte{21, 0x03, 0x03}
		st, consumed, produced, err = tls.engine_handshake(&eng, partial[:], out[:])
		testing.expect_value(t, st, tls.Engine_Status.Want_Read)
		testing.expect_value(t, consumed, 0)
		testing.expect_value(t, produced, 0)
		testing.expect_value(t, err, nil)

		// Full cleartext Alert(Fatal=2, Handshake_Failure=40).
		alert_rec := [7]byte{21, 0x03, 0x03, 0x00, 0x02, 2, 40}
		st, consumed, produced, err = tls.engine_handshake(&eng, alert_rec[:], out[:])
		testing.expect_value(t, st, tls.Engine_Status.Error)
		testing.expect_value(t, consumed, len(alert_rec))
		testing.expect_value(t, produced, 0) // Do not echo peer's alert.
		testing.expect_value(t, err, tls.Error(tls.Protocol_Error.Handshake_Failure))
	}

	// 2. Peer sends record with length > 16384 -> Record_Overflow + cleartext alert emitted.
	{
		eng: tls.Engine
		testing.expect_value(t, tls.engine_init_client(&eng, {host_name = "example.com"}), nil)
		defer tls.engine_destroy(&eng)

		out: [tls.ENGINE_MAX_HANDSHAKE_OUT_SIZE]byte
		st, consumed, produced, err := tls.engine_handshake(&eng, nil, out[:])
		testing.expect_value(t, st, tls.Engine_Status.Want_Write)
		testing.expect_value(t, err, nil)

		// Unprotected Handshake record header claiming length 0x4001 (16385 > 16384).
		overflow_hdr := [5]byte{22, 0x03, 0x03, 0x40, 0x01}
		st, consumed, produced, err = tls.engine_handshake(&eng, overflow_hdr[:], out[:])
		testing.expect_value(t, st, tls.Engine_Status.Error)
		testing.expect_value(t, consumed, 5)
		testing.expect_value(t, produced, 7) // Cleartext fatal Record_Overflow alert.
		testing.expect_value(t, out[0], u8(21))
		testing.expect_value(t, out[5], u8(2))  // Fatal
		testing.expect_value(t, out[6], u8(22)) // Record_Overflow
		testing.expect_value(t, err, tls.Error(tls.Protocol_Error.Record_Overflow))
	}
}
