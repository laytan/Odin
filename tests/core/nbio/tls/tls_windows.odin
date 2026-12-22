#+build windows
package test_core_nbio_tls

import nbio_tls "core:nbio/tls"
import "core:testing"
import "core:time"

import "suite"

_schannel_backend :: proc() -> suite.Backend {
	return {
		name           = "schannel",
		caps           = {.Nonblocking, .ALPN},
		min_server_ver = .TLS_1_2,
		make_provider  = proc(opts: suite.Provider_Opts, allocator := context.allocator) -> (prov: nbio_tls.Provider, extra: rawptr, err: nbio_tls.Error) {
			prov, err = nbio_tls.schannel_provider({
				alpn_protocols     = opts.alpn_protocols,
				unsafe_skip_verify = opts.unsafe_skip_verify,
			}, allocator)
			return prov, nil, err
		},
	}
}

@(test)
test_schannel_provider_lifecycle :: proc(t: ^testing.T) {
	suite.run_provider_lifecycle(t, _schannel_backend())
}

@(test)
test_schannel_nonblocking_handshake_timeout_and_concurrent_timer :: proc(t: ^testing.T) {
	suite.run_handshake_timeout(t, _schannel_backend())
}

@(test)
test_schannel_cancel_close_destroy_mid_handshake :: proc(t: ^testing.T) {
	suite.run_cancel_close_destroy_mid_handshake(t, _schannel_backend())
}

@(test)
test_schannel_echo_scatter_and_pipelined_sends :: proc(t: ^testing.T) {
	suite.run_echo_scatter_and_pipelined_sends(t, _schannel_backend())
}

@(test)
test_schannel_large_send_backpressure :: proc(t: ^testing.T) {
	suite.run_large_send_backpressure(t, _schannel_backend())
}

@(test)
test_schannel_close_notify_vs_abrupt_eof :: proc(t: ^testing.T) {
	suite.run_close_notify_vs_abrupt_eof(t, _schannel_backend())
}

@(test)
test_schannel_nonfatal_recv_timeout :: proc(t: ^testing.T) {
	suite.run_nonfatal_recv_timeout(t, _schannel_backend())
}

@(test)
test_schannel_cancel_and_destroy_mid_io :: proc(t: ^testing.T) {
	suite.run_cancel_and_destroy_mid_io(t, _schannel_backend())
}

@(test)
test_schannel_alpn :: proc(t: ^testing.T) {
	suite.run_alpn_and_ip_san(t, _schannel_backend())
}

@(test)
test_schannel_concurrent_connections :: proc(t: ^testing.T) {
	suite.run_concurrent_connections(t, _schannel_backend())
}

@(test)
test_schannel_send_timeout_at_zero_marks_tx_corrupted :: proc(t: ^testing.T) {
	suite.run_send_timeout_at_zero_marks_tx_corrupted(t, _schannel_backend())
}

@(test)
test_schannel_rx_timeout_not_starved_by_ready_tx :: proc(t: ^testing.T) {
	suite.run_rx_timeout_not_starved_by_ready_tx(t, _schannel_backend())
}

@(test)
test_schannel_idle_value_move :: proc(t: ^testing.T) {
	suite.run_idle_value_move(t, _schannel_backend())
}

// --- `schannel_provider`-specific tests ---

@(test)
test_schannel_invalid_utf8_hostname :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 15 * time.Second)
	prov, err := nbio_tls.schannel_provider({unsafe_skip_verify = true})
	testing.expect_value(t, err, nil)
	defer nbio_tls.destroy(&prov)

	bad_conn: nbio_tls.Connection
	bad_utf8 := [2]byte{0xff, 0xfe}
	testing.expect_value(t, nbio_tls.connection_init(&bad_conn, prov, {}, string(bad_utf8[:])), nbio_tls.Error(nbio_tls.TLS_Error.Invalid_Hostname))
}
