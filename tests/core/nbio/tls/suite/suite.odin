#+build !js
package nbio_tls_test_suite

import "core:fmt"
import "core:nbio"
import nbio_tls "core:nbio/tls"
import "core:net"
import "core:os"
import "core:testing"
import "core:time"

_server_min_ver :: proc(b: Backend) -> Protocol_Version {
	return b.min_server_ver != .Default ? b.min_server_ver : .TLS_1_2
}

_make_prov :: proc(t: ^testing.T, b: Backend, opts: Provider_Opts) -> (prov: nbio_tls.Provider, extra: rawptr, ok: bool) {
	err: nbio_tls.Error
	prov, extra, err = b.make_provider(opts)
	testing.expect_value(t, err, nil)
	return prov, extra, err == nil
}

_destroy_prov :: proc(b: Backend, prov: ^nbio_tls.Provider, extra: rawptr) {
	nbio_tls.destroy(prov)
	if b.destroy_extra != nil && extra != nil {
		b.destroy_extra(extra)
	}
}

run_provider_lifecycle :: proc(t: ^testing.T, b: Backend) {
	testing.set_fail_timeout(t, 15 * time.Second)
	testing.expect_value(t, nbio.acquire_thread_event_loop(), nil)
	defer nbio.release_thread_event_loop()

	// Default config init/destroy.
	{
		def_prov, def_extra, def_ok := _make_prov(t, b, {})
		if !def_ok { return }
		defer _destroy_prov(b, &def_prov, def_extra)

		conn: nbio_tls.Connection
		testing.expect_value(t, nbio_tls.connection_init(&conn, def_prov, {}, "odin-lang.org"), nil)
		nbio_tls.destroy(&conn)
	}

	opts := Provider_Opts{unsafe_skip_verify = true}
	if .ALPN in b.caps {
		opts.alpn_protocols = {"http/1.1"}
	}
	prov, extra, ok := _make_prov(t, b, opts)
	if !ok { return }
	defer _destroy_prov(b, &prov, extra)

	// Invalid hostnames (empty, NUL, invalid UTF-8, host:port, bracketed IP) are rejected upfront with zero leaks.
	bad_conn: nbio_tls.Connection
	bad_utf8 := [2]byte{0xff, 0xfe}
	testing.expect_value(t, nbio_tls.connection_init(&bad_conn, prov, {}, ""), nbio_tls.Error(nbio_tls.TLS_Error.Invalid_Hostname))
	testing.expect_value(t, nbio_tls.connection_init(&bad_conn, prov, {}, "bad\x00host"), nbio_tls.Error(nbio_tls.TLS_Error.Invalid_Hostname))
	testing.expect_value(t, nbio_tls.connection_init(&bad_conn, prov, {}, string(bad_utf8[:])), nbio_tls.Error(nbio_tls.TLS_Error.Invalid_Hostname))
	testing.expect_value(t, nbio_tls.connection_init(&bad_conn, prov, {}, "127.0.0.1:443"), nbio_tls.Error(nbio_tls.TLS_Error.Invalid_Hostname))
	testing.expect_value(t, nbio_tls.connection_init(&bad_conn, prov, {}, "example.com:443"), nbio_tls.Error(nbio_tls.TLS_Error.Invalid_Hostname))
	testing.expect_value(t, nbio_tls.connection_init(&bad_conn, prov, {}, "[::1]"), nbio_tls.Error(nbio_tls.TLS_Error.Invalid_Hostname))
	testing.expect_value(t, nbio_tls.connection_init(&bad_conn, prov, {}, "[::1]:443"), nbio_tls.Error(nbio_tls.TLS_Error.Invalid_Hostname))

	// `handshake` on an empty `{}` socket fails asynchronously with `TLS_Error.Closed`.
	{
		empty_conn: nbio_tls.Connection
		testing.expect_value(t, nbio_tls.connection_init(&empty_conn, prov, {}, "example.com"), nil)
		defer nbio_tls.destroy(&empty_conn)

		HS_State :: struct {
			called: bool,
			err:    nbio_tls.Error,
		}
		hs_st: HS_State
		nbio_tls.handshake(&empty_conn, proc(_: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
			st := (^HS_State)(ud)
			st.called = true
			st.err    = err
		}, &hs_st)
		testing.expect(t, !hs_st.called)
		testing.expect_value(t, nbio.run(), nil)
		testing.expect(t, hs_st.called)
		testing.expect_value(t, hs_st.err, nbio_tls.Error(nbio_tls.TLS_Error.Closed))
	}

	conn: nbio_tls.Connection
	testing.expect_value(t, nbio_tls.connection_init(&conn, prov, {}, "example.com"), nil)
	testing.expect_value(t, nbio_tls.alpn_protocol(&conn), "")

	State :: struct {
		send_called:  bool,
		send_err:     nbio_tls.Error,
		recv_called:  bool,
		recv_err:     nbio_tls.Error,
		sf_called:    bool,
		sf_err:       nbio_tls.Error,
		close_called: bool,
	}
	st: State

	nbio_tls.send(&conn, transmute([]byte)string("ping"), proc(_: ^nbio_tls.Connection, _: int, err: nbio_tls.Error, ud: rawptr) {
		st := (^State)(ud)
		st.send_called = true
		st.send_err    = err
	}, &st)
	testing.expect(t, !st.send_called) // Non-reentrant async delivery.

	rbuf: [16]byte
	nbio_tls.recv(&conn, rbuf[:], proc(_: ^nbio_tls.Connection, _: int, err: nbio_tls.Error, ud: rawptr) {
		st := (^State)(ud)
		st.recv_called = true
		st.recv_err    = err
	}, &st)
	testing.expect(t, !st.recv_called)
	testing.expect_value(t, nbio.run(), nil)

	testing.expect(t, st.send_called)
	testing.expect_value(t, st.send_err, nbio_tls.Error(nbio_tls.TLS_Error.Closed))
	testing.expect(t, st.recv_called)
	testing.expect_value(t, st.recv_err, nbio_tls.Error(nbio_tls.TLS_Error.Closed))

	if .Sendfile_KTLS not_in b.caps {
		nbio_tls.sendfile(&conn, {}, proc(_: ^nbio_tls.Connection, _: int, err: nbio_tls.Error, ud: rawptr) {
			st := (^State)(ud)
			st.sf_called = true
			st.sf_err    = err
		}, &st, offset = 0, nbytes = 16)
		testing.expect(t, !st.sf_called)
		testing.expect_value(t, nbio.run(), nil)
		testing.expect(t, st.sf_called)
		testing.expect_value(t, st.sf_err, nbio_tls.Error(nbio_tls.TLS_Error.Unsupported))
	}

	nbio_tls.close(&conn, proc(_: ^nbio_tls.Connection, _: nbio_tls.Error, ud: rawptr) {
		(^State)(ud).close_called = true
	}, &st)
	testing.expect(t, !st.close_called)
	testing.expect_value(t, nbio.run(), nil)
	testing.expect(t, st.close_called)

	nbio_tls.cancel(&conn)
	nbio_tls.destroy(&conn)
	nbio_tls.destroy(&conn) // Double destroy is safe.
}

run_handshake_timeout :: proc(t: ^testing.T, b: Backend) {
	testing.set_fail_timeout(t, 15 * time.Second)
	prov, extra, ok := _make_prov(t, b, {unsafe_skip_verify = true})
	if !ok { return }
	defer _destroy_prov(b, &prov, extra)

	if .Nonblocking not_in b.caps {
		listener, lerr := net.listen_tcp({address = net.IP4_Loopback, port = 0})
		testing.expect_value(t, lerr, nil)
		if lerr != nil { return }
		defer net.close(listener)

		ep, berr := net.bound_endpoint(listener)
		testing.expect_value(t, berr, nil)
		if berr != nil { return }

		client_sock, derr := net.dial_tcp(ep)
		testing.expect_value(t, derr, nil)
		if derr != nil { return }

		// Pass a non-blocking socket (as returned by `nbio.dial`) to verify provider switches it cleanly.
		testing.expect_value(t, net.set_blocking(client_sock, false), nil)

		server_sock, _, aerr := net.accept_tcp(listener)
		testing.expect_value(t, aerr, nil)
		defer if aerr == nil { net.close(server_sock) }

		conn: nbio_tls.Connection
		cerr := nbio_tls.connection_init(&conn, prov, client_sock, "localhost")
		testing.expect_value(t, cerr, nil)
		defer nbio_tls.destroy(&conn)

		testing.expect_value(t, nbio.acquire_thread_event_loop(), nil)
		defer nbio.release_thread_event_loop()

		hs_err: nbio_tls.Error
		hs_called := false
		State :: struct {
			err:    ^nbio_tls.Error,
			called: ^bool,
		}
		st := State{err = &hs_err, called = &hs_called}
		nbio_tls.handshake(&conn, proc(_: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
			st := (^State)(ud)
			st.called^ = true
			st.err^    = err
		}, &st, timeout = 30 * time.Millisecond)

		testing.expect(t, !hs_called)
		testing.expect_value(t, nbio.run(), nil)
		testing.expect(t, hs_called)
		testing.expect_value(t, hs_err, nbio_tls.Error(nbio_tls.TLS_Error.Handshake_Timeout))
		return
	}

	testing.expect_value(t, nbio.acquire_thread_event_loop(), nil)
	defer nbio.release_thread_event_loop()

	listener, lerr := nbio.listen_tcp({address = net.IP4_Loopback, port = 0})
	testing.expect_value(t, lerr, nil)
	if lerr != nil { return }
	defer {
		nbio.close(listener)
		_ = nbio.run()
	}

	ep, berr := net.bound_endpoint(listener)
	testing.expect_value(t, berr, nil)
	if berr != nil { return }

	Ctx :: struct {
		t:           ^testing.T,
		prov:        nbio_tls.Provider,
		conn:        nbio_tls.Connection,
		server_sock: nbio.TCP_Socket,
		timer_fired: bool,
		hs_done:     bool,
		hs_err:      nbio_tls.Error,
	}
	ctx := Ctx{t = t, prov = prov}

	nbio.accept_poly(listener, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
		if op.accept.err == nil { ctx.server_sock = op.accept.client }
	})

	nbio.dial_poly(ep, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
		testing.expect_value(ctx.t, op.dial.err, nil)
		if op.dial.err != nil { return }

		cerr := nbio_tls.connection_init(&ctx.conn, ctx.prov, op.dial.socket, "localhost")
		testing.expect_value(ctx.t, cerr, nil)
		if cerr != nil {
			nbio.close(op.dial.socket)
			return
		}

		// Start a non-blocking handshake against a silent peer; a shorter timer on the same
		// event loop MUST fire before the handshake times out.
		nbio_tls.handshake(&ctx.conn, proc(_: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
			ctx := (^Ctx)(ud)
			ctx.hs_done = true
			ctx.hs_err  = err
		}, ctx, timeout = 250 * time.Millisecond)

		nbio.timeout_poly(15 * time.Millisecond, ctx, proc(_: ^nbio.Operation, ctx: ^Ctx) {
			if !ctx.hs_done { ctx.timer_fired = true }
		})
	})

	testing.expect_value(t, nbio.run(), nil)
	testing.expect(t, ctx.timer_fired)
	testing.expect(t, ctx.hs_done)
	testing.expect_value(t, ctx.hs_err, nbio_tls.Error(nbio_tls.TLS_Error.Handshake_Timeout))

	nbio_tls.destroy(&ctx.conn)
	if ctx.server_sock != {} {
		nbio.close(ctx.server_sock)
		_ = nbio.run()
	}
}

run_cancel_close_destroy_mid_handshake :: proc(t: ^testing.T, b: Backend) {
	if .Nonblocking not_in b.caps { return }
	testing.set_fail_timeout(t, 15 * time.Second)
	testing.expect_value(t, nbio.acquire_thread_event_loop(), nil)
	defer nbio.release_thread_event_loop()

	listener, lerr := nbio.listen_tcp({address = net.IP4_Loopback, port = 0})
	testing.expect_value(t, lerr, nil)
	if lerr != nil { return }
	defer {
		nbio.close(listener)
		_ = nbio.run()
	}

	ep, berr := net.bound_endpoint(listener)
	testing.expect_value(t, berr, nil)
	if berr != nil { return }

	prov, extra, ok := _make_prov(t, b, {unsafe_skip_verify = true})
	if !ok { return }
	defer _destroy_prov(b, &prov, extra)

	// Sub-case 1: `cancel(&conn)` mid-handshake delivers `TLS_Error.Canceled`.
	{
		Ctx :: struct {
			prov:        nbio_tls.Provider,
			conn:        nbio_tls.Connection,
			server_sock: nbio.TCP_Socket,
			hs_err:      nbio_tls.Error,
			hs_done:     bool,
		}
		ctx := Ctx{prov = prov}

		nbio.accept_poly(listener, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
			if op.accept.err == nil { ctx.server_sock = op.accept.client }
		})
		nbio.dial_poly(ep, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
			if op.dial.err != nil { return }
			if nbio_tls.connection_init(&ctx.conn, ctx.prov, op.dial.socket, "localhost") != nil {
				nbio.close(op.dial.socket)
				return
			}
			nbio_tls.handshake(&ctx.conn, proc(_: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
				ctx := (^Ctx)(ud)
				ctx.hs_done = true
				ctx.hs_err  = err
			}, ctx, timeout = 5 * time.Second)

			nbio.timeout_poly(15 * time.Millisecond, ctx, proc(_: ^nbio.Operation, ctx: ^Ctx) {
				nbio_tls.cancel(&ctx.conn)
			})
		})

		testing.expect_value(t, nbio.run(), nil)
		testing.expect(t, ctx.hs_done)
		testing.expect_value(t, ctx.hs_err, nbio_tls.Error(nbio_tls.TLS_Error.Canceled))

		nbio_tls.destroy(&ctx.conn)
		if ctx.server_sock != {} {
			nbio.close(ctx.server_sock)
			_ = nbio.run()
		}
	}

	// Sub-case 2: `destroy(&conn)` mid-handshake suppresses callback and frees state cleanly.
	{
		Ctx :: struct {
			prov:        nbio_tls.Provider,
			conn:        nbio_tls.Connection,
			server_sock: nbio.TCP_Socket,
			cb_called:   bool,
		}
		ctx := Ctx{prov = prov}

		nbio.accept_poly(listener, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
			if op.accept.err == nil { ctx.server_sock = op.accept.client }
		})
		nbio.dial_poly(ep, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
			if op.dial.err != nil { return }
			if nbio_tls.connection_init(&ctx.conn, ctx.prov, op.dial.socket, "localhost") != nil {
				nbio.close(op.dial.socket)
				return
			}
			nbio_tls.handshake(&ctx.conn, proc(_: ^nbio_tls.Connection, _: nbio_tls.Error, ud: rawptr) {
				(^Ctx)(ud).cb_called = true
			}, ctx, timeout = 5 * time.Second)

			nbio.timeout_poly(15 * time.Millisecond, ctx, proc(_: ^nbio.Operation, ctx: ^Ctx) {
				nbio_tls.destroy(&ctx.conn)
			})
		})

		testing.expect_value(t, nbio.run(), nil)
		testing.expect(t, !ctx.cb_called)
		if ctx.server_sock != {} {
			nbio.close(ctx.server_sock)
			_ = nbio.run()
		}
	}

	// Sub-case 3: `close(&conn)` mid-handshake delivers `TLS_Error.Canceled` to handshake
	// AND completes close's callback cleanly.
	{
		Ctx :: struct {
			prov:        nbio_tls.Provider,
			conn:        nbio_tls.Connection,
			server_sock: nbio.TCP_Socket,
			hs_done:     bool,
			hs_err:      nbio_tls.Error,
			close_done:  bool,
			close_err:   nbio_tls.Error,
		}
		ctx := Ctx{prov = prov}

		nbio.accept_poly(listener, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
			if op.accept.err == nil { ctx.server_sock = op.accept.client }
		})
		nbio.dial_poly(ep, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
			if op.dial.err != nil { return }
			if nbio_tls.connection_init(&ctx.conn, ctx.prov, op.dial.socket, "localhost") != nil {
				nbio.close(op.dial.socket)
				return
			}
			nbio_tls.handshake(&ctx.conn, proc(_: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
				ctx := (^Ctx)(ud)
				ctx.hs_done = true
				ctx.hs_err  = err
			}, ctx, timeout = 5 * time.Second)

			nbio.timeout_poly(15 * time.Millisecond, ctx, proc(_: ^nbio.Operation, ctx: ^Ctx) {
				nbio_tls.close(&ctx.conn, proc(_: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
					ctx := (^Ctx)(ud)
					ctx.close_done = true
					ctx.close_err  = err
				}, ctx)
			})
		})

		testing.expect_value(t, nbio.run(), nil)
		testing.expect(t, ctx.hs_done)
		testing.expect_value(t, ctx.hs_err, nbio_tls.Error(nbio_tls.TLS_Error.Canceled))
		testing.expect(t, ctx.close_done)
		testing.expect_value(t, ctx.close_err, nil)
		nbio_tls.destroy(&ctx.conn)
		if ctx.server_sock != {} {
			nbio.close(ctx.server_sock)
			_ = nbio.run()
		}
	}
}

run_echo_scatter_and_pipelined_sends :: proc(t: ^testing.T, b: Backend) {
	testing.set_fail_timeout(t, 15 * time.Second)
	testing.expect_value(t, nbio.acquire_thread_event_loop(), nil)
	defer nbio.release_thread_event_loop()

	srv, srv_ok := test_server_start(t, .Echo_Clean_Close, num_conns = 1, min_ver = _server_min_ver(b))
	if !srv_ok { return }
	defer test_server_destroy(srv)

	prov, extra, ok := _make_prov(t, b, {unsafe_skip_verify = true})
	if !ok { return }
	defer _destroy_prov(b, &prov, extra)

	Ctx :: struct {
		t:         ^testing.T,
		prov:      nbio_tls.Provider,
		conn:      nbio_tls.Connection,
		send1_n:   int,
		send2_n:   int,
		send_err1: nbio_tls.Error,
		send_err2: nbio_tls.Error,
		rbuf:      [128]byte,
		got:       int,
		done:      bool,
	}
	ctx := Ctx{t = t, prov = prov}

	nbio.dial_poly(srv.ep, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
		testing.expect_value(ctx.t, op.dial.err, nil)
		if op.dial.err != nil { return }
		if nbio_tls.connection_init(&ctx.conn, ctx.prov, op.dial.socket, "localhost") != nil {
			nbio.close(op.dial.socket)
			return
		}

		nbio_tls.handshake(&ctx.conn, proc(conn: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
			ctx := (^Ctx)(ud)
			testing.expect_value(ctx.t, err, nil)
			if err != nil { nbio_tls.destroy(conn); return }

			// First send uses >3 stack-allocated scatter slices (exercising `_Buf_List` overflow
			// + outer-slice copy); once it finishes, chain a second send using the `[]byte` overload.
			parts := [5][]byte{
				transmute([]byte)string("one-"),
				transmute([]byte)string("two-"),
				transmute([]byte)string("three-"),
				transmute([]byte)string("four-"),
				transmute([]byte)string("five|"),
			}
			nbio_tls.send(conn, parts[:], proc(conn: ^nbio_tls.Connection, n: int, err: nbio_tls.Error, ud: rawptr) {
				ctx := (^Ctx)(ud)
				ctx.send1_n   = n
				ctx.send_err1 = err
				if err != nil { return }
				nbio_tls.send(conn, transmute([]byte)string("six"), proc(_: ^nbio_tls.Connection, n: int, err: nbio_tls.Error, ud: rawptr) {
					ctx := (^Ctx)(ud)
					ctx.send2_n   = n
					ctx.send_err2 = err
				}, ctx, timeout = 2 * time.Second)
			}, ctx, timeout = 2 * time.Second)

			// Simultaneously issue `recv` (full-duplex for non-blocking; runs after sends for blocking).
			_read_more :: proc(conn: ^nbio_tls.Connection, n: int, err: nbio_tls.Error, ud: rawptr) {
				ctx := (^Ctx)(ud)
				testing.expect_value(ctx.t, err, nil)
				if err != nil { nbio_tls.destroy(conn); return }
				ctx.got += n
				expected :: "one-two-three-four-five|six"
				if ctx.got < len(expected) {
					nbio_tls.recv(conn, ctx.rbuf[ctx.got:], _read_more, ctx, timeout = 2 * time.Second)
					return
				}
				ctx.done = true
				nbio_tls.close(conn, proc(conn: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
					testing.expect_value((^Ctx)(ud).t, err, nil)
					nbio_tls.destroy(conn)
				}, ctx)
			}
			nbio_tls.recv(conn, ctx.rbuf[:], _read_more, ctx, timeout = 2 * time.Second)
		}, ctx, timeout = 2 * time.Second)
	})

	testing.expect_value(t, nbio.run(), nil)
	testing.expect(t, ctx.done)
	testing.expect_value(t, ctx.send_err1, nil)
	testing.expect_value(t, ctx.send_err2, nil)
	testing.expect_value(t, ctx.send1_n, 24)
	testing.expect_value(t, ctx.send2_n, 3)
	testing.expect_value(t, string(ctx.rbuf[:ctx.got]), "one-two-three-four-five|six")
}

run_large_send_backpressure :: proc(t: ^testing.T, b: Backend) {
	testing.set_fail_timeout(t, 15 * time.Second)
	testing.expect_value(t, nbio.acquire_thread_event_loop(), nil)
	defer nbio.release_thread_event_loop()

	PAYLOAD_SIZE :: 2 * 1024 * 1024 // 2 MiB forces multiple backpressure / write cycles.
	srv, srv_ok := test_server_start(t, .Drain_And_Echo_Count, num_conns = 1, expect_bytes = PAYLOAD_SIZE, min_ver = _server_min_ver(b))
	if !srv_ok { return }
	defer test_server_destroy(srv)

	prov, extra, ok := _make_prov(t, b, {unsafe_skip_verify = true})
	if !ok { return }
	defer _destroy_prov(b, &prov, extra)

	payload := make([]byte, PAYLOAD_SIZE)
	defer delete(payload)
	for &v, i in payload { v = u8(i & 0xFF) }

	Ctx :: struct {
		t:       ^testing.T,
		prov:    nbio_tls.Provider,
		conn:    nbio_tls.Connection,
		payload: []byte,
		sent:    int,
		rbuf:    [8]byte,
		got:     int,
		ok:      bool,
	}
	ctx := Ctx{t = t, prov = prov, payload = payload}

	nbio.dial_poly(srv.ep, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
		if op.dial.err != nil { return }
		if nbio_tls.connection_init(&ctx.conn, ctx.prov, op.dial.socket, "localhost") != nil {
			nbio.close(op.dial.socket)
			return
		}
		nbio_tls.handshake(&ctx.conn, proc(conn: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
			ctx := (^Ctx)(ud)
			testing.expect_value(ctx.t, err, nil)
			if err != nil { nbio_tls.destroy(conn); return }

			nbio_tls.send(conn, ctx.payload, proc(_: ^nbio_tls.Connection, n: int, err: nbio_tls.Error, ud: rawptr) {
				ctx := (^Ctx)(ud)
				testing.expect_value(ctx.t, err, nil)
				ctx.sent = n
			}, ctx, timeout = 10 * time.Second)

			nbio_tls.recv(conn, ctx.rbuf[:], proc(conn: ^nbio_tls.Connection, n: int, err: nbio_tls.Error, ud: rawptr) {
				ctx := (^Ctx)(ud)
				testing.expect_value(ctx.t, err, nil)
				ctx.got = n
				ctx.ok  = err == nil && string(ctx.rbuf[:n]) == "OK"
				nbio_tls.close(conn, proc(conn: ^nbio_tls.Connection, _: nbio_tls.Error, _: rawptr) {
					nbio_tls.destroy(conn)
				})
			}, ctx, timeout = 10 * time.Second)
		}, ctx, timeout = 5 * time.Second)
	})

	testing.expect_value(t, nbio.run(), nil)
	testing.expect_value(t, ctx.sent, PAYLOAD_SIZE)
	testing.expect(t, ctx.ok)
}

run_close_notify_vs_abrupt_eof :: proc(t: ^testing.T, b: Backend) {
	testing.set_fail_timeout(t, 15 * time.Second)
	testing.expect_value(t, nbio.acquire_thread_event_loop(), nil)
	defer nbio.release_thread_event_loop()

	prov, extra, ok := _make_prov(t, b, {unsafe_skip_verify = true})
	if !ok { return }
	defer _destroy_prov(b, &prov, extra)

	run_case :: proc(t: ^testing.T, b: Backend, prov: nbio_tls.Provider, mode: Server_Mode, expected_eof: nbio_tls.TLS_Error) {
		srv, srv_ok := test_server_start(t, mode, num_conns = 1, payload = "hi", min_ver = _server_min_ver(b))
		if !srv_ok { return }
		defer test_server_destroy(srv)

		Ctx :: struct {
			t:       ^testing.T,
			prov:    nbio_tls.Provider,
			conn:    nbio_tls.Connection,
			rbuf:    [32]byte,
			got:     int,
			eof_err: nbio_tls.Error,
		}
		ctx := Ctx{t = t, prov = prov}

		nbio.dial_poly(srv.ep, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
			if op.dial.err != nil { return }
			if nbio_tls.connection_init(&ctx.conn, ctx.prov, op.dial.socket, "localhost") != nil {
				nbio.close(op.dial.socket)
				return
			}
			nbio_tls.handshake(&ctx.conn, proc(conn: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
				ctx := (^Ctx)(ud)
				testing.expect_value(ctx.t, err, nil)
				if err != nil { nbio_tls.destroy(conn); return }

				_drain :: proc(conn: ^nbio_tls.Connection, n: int, err: nbio_tls.Error, ud: rawptr) {
					ctx := (^Ctx)(ud)
					if err != nil {
						ctx.eof_err = err
						nbio_tls.destroy(conn)
						return
					}
					ctx.got += n
					nbio_tls.recv(conn, ctx.rbuf[ctx.got:], _drain, ctx, timeout = 2 * time.Second)
				}
				nbio_tls.recv(conn, ctx.rbuf[:], _drain, ctx, timeout = 2 * time.Second)
			}, ctx, timeout = 2 * time.Second)
		})

		testing.expect_value(t, nbio.run(), nil)
		testing.expect_value(t, string(ctx.rbuf[:ctx.got]), "hi")
		testing.expect_value(t, ctx.eof_err, nbio_tls.Error(expected_eof))
	}

	run_case(t, b, prov, .Send_And_Clean_Close, .Close_Notify)
	run_case(t, b, prov, .Send_And_Abrupt_Drop, .Closed)
}

run_nonfatal_recv_timeout :: proc(t: ^testing.T, b: Backend) {
	testing.set_fail_timeout(t, 15 * time.Second)
	testing.expect_value(t, nbio.acquire_thread_event_loop(), nil)
	defer nbio.release_thread_event_loop()

	srv, srv_ok := test_server_start(t, .Delayed_Send, num_conns = 1, payload = "later", delay = 250 * time.Millisecond, min_ver = _server_min_ver(b))
	if !srv_ok { return }
	defer test_server_destroy(srv)

	prov, extra, ok := _make_prov(t, b, {unsafe_skip_verify = true})
	if !ok { return }
	defer _destroy_prov(b, &prov, extra)

	Ctx :: struct {
		t:         ^testing.T,
		prov:      nbio_tls.Provider,
		conn:      nbio_tls.Connection,
		rbuf:      [32]byte,
		timed_out: bool,
		got:       int,
	}
	ctx := Ctx{t = t, prov = prov}

	nbio.dial_poly(srv.ep, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
		if op.dial.err != nil { return }
		if nbio_tls.connection_init(&ctx.conn, ctx.prov, op.dial.socket, "localhost") != nil {
			nbio.close(op.dial.socket)
			return
		}
		nbio_tls.handshake(&ctx.conn, proc(conn: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
			ctx := (^Ctx)(ud)
			testing.expect_value(ctx.t, err, nil)
			if err != nil { nbio_tls.destroy(conn); return }

			// First recv times out before server sends; stream must remain intact for the second recv.
			nbio_tls.recv(conn, ctx.rbuf[:], proc(conn: ^nbio_tls.Connection, _: int, err: nbio_tls.Error, ud: rawptr) {
				ctx := (^Ctx)(ud)
				ctx.timed_out = (err == nbio_tls.Error(nbio_tls.TLS_Error.Timeout))
				nbio_tls.recv(conn, ctx.rbuf[:], proc(conn: ^nbio_tls.Connection, n: int, err: nbio_tls.Error, ud: rawptr) {
					ctx := (^Ctx)(ud)
					testing.expect_value(ctx.t, err, nil)
					ctx.got = n
					nbio_tls.destroy(conn)
				}, ctx, timeout = 2 * time.Second)
			}, ctx, timeout = 20 * time.Millisecond)
		}, ctx, timeout = 2 * time.Second)
	})

	testing.expect_value(t, nbio.run(), nil)
	testing.expect(t, ctx.timed_out)
	testing.expect_value(t, string(ctx.rbuf[:ctx.got]), "later")
}

run_cancel_and_destroy_mid_io :: proc(t: ^testing.T, b: Backend) {
	if .Nonblocking not_in b.caps { return }
	testing.set_fail_timeout(t, 15 * time.Second)
	testing.expect_value(t, nbio.acquire_thread_event_loop(), nil)
	defer nbio.release_thread_event_loop()

	srv, srv_ok := test_server_start(t, .Delayed_Send, num_conns = 2, payload = "never", delay = 500 * time.Millisecond, min_ver = _server_min_ver(b))
	if !srv_ok { return }
	defer test_server_destroy(srv)

	prov, extra, ok := _make_prov(t, b, {unsafe_skip_verify = true})
	if !ok { return }
	defer _destroy_prov(b, &prov, extra)

	// Sub-case 1: `cancel(&conn)` mid-recv completes with `TLS_Error.Canceled`.
	{
		Ctx :: struct {
			t:        ^testing.T,
			prov:     nbio_tls.Provider,
			conn:     nbio_tls.Connection,
			rbuf:     [16]byte,
			recv_err: nbio_tls.Error,
			done:     bool,
		}
		ctx := Ctx{t = t, prov = prov}

		nbio.dial_poly(srv.ep, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
			if op.dial.err != nil { return }
			if nbio_tls.connection_init(&ctx.conn, ctx.prov, op.dial.socket, "localhost") != nil {
				nbio.close(op.dial.socket)
				return
			}
			nbio_tls.handshake(&ctx.conn, proc(conn: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
				ctx := (^Ctx)(ud)
				testing.expect_value(ctx.t, err, nil)
				if err != nil { nbio_tls.destroy(conn); return }

				nbio_tls.recv(conn, ctx.rbuf[:], proc(conn: ^nbio_tls.Connection, _: int, err: nbio_tls.Error, ud: rawptr) {
					ctx := (^Ctx)(ud)
					ctx.recv_err = err
					ctx.done     = true
					nbio_tls.destroy(conn)
				}, ctx, timeout = 5 * time.Second)

				nbio.timeout_poly(15 * time.Millisecond, ctx, proc(_: ^nbio.Operation, ctx: ^Ctx) {
					nbio_tls.cancel(&ctx.conn)
				})
			}, ctx, timeout = 2 * time.Second)
		})

		testing.expect_value(t, nbio.run(), nil)
		testing.expect(t, ctx.done)
		testing.expect_value(t, ctx.recv_err, nbio_tls.Error(nbio_tls.TLS_Error.Canceled))
	}

	// Sub-case 2: `destroy(&conn)` mid-recv suppresses callback cleanly with zero leaks.
	{
		Ctx :: struct {
			t:         ^testing.T,
			prov:      nbio_tls.Provider,
			conn:      nbio_tls.Connection,
			rbuf:      [16]byte,
			cb_called: bool,
		}
		ctx := Ctx{t = t, prov = prov}

		nbio.dial_poly(srv.ep, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
			if op.dial.err != nil { return }
			if nbio_tls.connection_init(&ctx.conn, ctx.prov, op.dial.socket, "localhost") != nil {
				nbio.close(op.dial.socket)
				return
			}
			nbio_tls.handshake(&ctx.conn, proc(conn: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
				ctx := (^Ctx)(ud)
				testing.expect_value(ctx.t, err, nil)
				if err != nil { nbio_tls.destroy(conn); return }

				nbio_tls.recv(conn, ctx.rbuf[:], proc(_: ^nbio_tls.Connection, _: int, _: nbio_tls.Error, ud: rawptr) {
					(^Ctx)(ud).cb_called = true
				}, ctx, timeout = 5 * time.Second)

				nbio.timeout_poly(15 * time.Millisecond, ctx, proc(_: ^nbio.Operation, ctx: ^Ctx) {
					nbio_tls.destroy(&ctx.conn)
				})
			}, ctx, timeout = 2 * time.Second)
		})

		testing.expect_value(t, nbio.run(), nil)
		testing.expect(t, !ctx.cb_called)
	}
}

run_certificate_verification :: proc(t: ^testing.T, b: Backend) {
	if .Custom_CA not_in b.caps { return }
	testing.set_fail_timeout(t, 15 * time.Second)
	testing.expect_value(t, nbio.acquire_thread_event_loop(), nil)
	defer nbio.release_thread_event_loop()

	srv, srv_ok := test_server_start(t, .Send_And_Clean_Close, num_conns = 3, payload = "ok", min_ver = _server_min_ver(b))
	if !srv_ok { return }
	defer test_server_destroy(srv)

	ca_name := fmt.tprintf("odin_test_tls_%s_ca.pem", b.name)
	ca_path, ca_ok := write_temp_ca_file(t, ca_name)
	if !ca_ok { return }
	defer {
		os.remove(ca_path)
		delete(ca_path)
	}

	do_hs :: proc(t: ^testing.T, ep: net.Endpoint, prov: nbio_tls.Provider, host: string) -> nbio_tls.Error {
		Ctx :: struct {
			prov:   nbio_tls.Provider,
			conn:   nbio_tls.Connection,
			host:   string,
			hs_err: nbio_tls.Error,
		}
		ctx := Ctx{prov = prov, host = host}
		nbio.dial_poly(ep, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
			if op.dial.err != nil { return }
			if nbio_tls.connection_init(&ctx.conn, ctx.prov, op.dial.socket, ctx.host) != nil {
				nbio.close(op.dial.socket)
				return
			}
			nbio_tls.handshake(&ctx.conn, proc(conn: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
				(^Ctx)(ud).hs_err = err
				nbio_tls.destroy(conn)
			}, ctx, timeout = 2 * time.Second)
		})
		testing.expect_value(t, nbio.run(), nil)
		return ctx.hs_err
	}

	// 1. Default system CA store rejects self-signed cert.
	def_prov, def_extra, def_ok := _make_prov(t, b, {})
	if !def_ok { return }
	defer _destroy_prov(b, &def_prov, def_extra)
	def_err := do_hs(t, srv.ep, def_prov, "localhost")
	if .Detailed_Cert_Errors in b.caps {
		testing.expect_value(t, def_err, nbio_tls.Error(nbio_tls.TLS_Error.Certificate_Unknown_CA))
	} else {
		testing.expect(t, def_err == nbio_tls.Error(nbio_tls.TLS_Error.Certificate_Unknown_CA) || def_err == nbio_tls.Error(nbio_tls.TLS_Error.Certificate_Invalid))
	}

	// 2. Custom CA verifies matching hostname ("localhost").
	ca_prov, ca_extra, cap_ok := _make_prov(t, b, {ca_pem = TEST_CERT_PEM, ca_file = ca_path})
	if !cap_ok { return }
	defer _destroy_prov(b, &ca_prov, ca_extra)
	testing.expect_value(t, do_hs(t, srv.ep, ca_prov, "localhost"), nil)

	// 3. Custom CA rejects mismatched hostname ("wrong.example").
	mismatch_err := do_hs(t, srv.ep, ca_prov, "wrong.example")
	if .Detailed_Cert_Errors in b.caps {
		testing.expect_value(t, mismatch_err, nbio_tls.Error(nbio_tls.TLS_Error.Certificate_Hostname_Mismatch))
	} else {
		testing.expect(t, mismatch_err == nbio_tls.Error(nbio_tls.TLS_Error.Certificate_Hostname_Mismatch) || mismatch_err == nbio_tls.Error(nbio_tls.TLS_Error.Certificate_Invalid))
	}
}

run_alpn_and_ip_san :: proc(t: ^testing.T, b: Backend) {
	if .ALPN not_in b.caps { return }
	testing.set_fail_timeout(t, 15 * time.Second)
	testing.expect_value(t, nbio.acquire_thread_event_loop(), nil)
	defer nbio.release_thread_event_loop()

	srv, srv_ok := test_server_start(t, .Send_And_Clean_Close, num_conns = 1, payload = "alpn-ok", min_ver = _server_min_ver(b))
	if !srv_ok { return }
	defer test_server_destroy(srv)

	use_ip_san := .IP_SAN in b.caps && .Custom_CA in b.caps
	opts := Provider_Opts{alpn_protocols = {"h2", "http/1.1"}}
	ca_path: string
	if use_ip_san {
		ca_ok: bool
		ca_path, ca_ok = write_temp_ca_file(t, fmt.tprintf("odin_test_tls_%s_ip_ca.pem", b.name))
		if !ca_ok { return }
		opts.ca_pem  = TEST_CERT_PEM
		opts.ca_file = ca_path
	} else {
		opts.unsafe_skip_verify = true
	}
	defer if len(ca_path) > 0 {
		os.remove(ca_path)
		delete(ca_path)
	}

	prov, extra, ok := _make_prov(t, b, opts)
	if !ok { return }
	defer _destroy_prov(b, &prov, extra)

	Ctx :: struct {
		t:    ^testing.T,
		prov: nbio_tls.Provider,
		conn: nbio_tls.Connection,
		host: string,
		done: bool,
	}
	ctx := Ctx{t = t, prov = prov, host = use_ip_san ? "127.0.0.1" : "localhost"}

	nbio.dial_poly(srv.ep, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
		if op.dial.err != nil { return }
		if nbio_tls.connection_init(&ctx.conn, ctx.prov, op.dial.socket, ctx.host) != nil {
			nbio.close(op.dial.socket)
			return
		}
		nbio_tls.handshake(&ctx.conn, proc(conn: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
			ctx := (^Ctx)(ud)
			testing.expect_value(ctx.t, err, nil)
			if err == nil {
				testing.expect_value(ctx.t, nbio_tls.alpn_protocol(conn), "http/1.1")
				ctx.done = true
			}
			nbio_tls.destroy(conn)
		}, ctx, timeout = 2 * time.Second)
	})

	testing.expect_value(t, nbio.run(), nil)
	testing.expect(t, ctx.done)
}

run_concurrent_connections :: proc(t: ^testing.T, b: Backend) {
	if .Nonblocking not_in b.caps { return }
	testing.set_fail_timeout(t, 15 * time.Second)
	testing.expect_value(t, nbio.acquire_thread_event_loop(), nil)
	defer nbio.release_thread_event_loop()

	N :: 4
	srv, srv_ok := test_server_start(t, .Send_And_Clean_Close, num_conns = N, payload = "concurrent", min_ver = _server_min_ver(b))
	if !srv_ok { return }
	defer test_server_destroy(srv)

	prov, extra, ok := _make_prov(t, b, {unsafe_skip_verify = true})
	if !ok { return }
	defer _destroy_prov(b, &prov, extra)

	Slot :: struct {
		t:    ^testing.T,
		prov: nbio_tls.Provider,
		conn: nbio_tls.Connection,
		rbuf: [32]byte,
		got:  int,
		done: bool,
	}
	slots: [N]Slot
	for &s in slots {
		s.t    = t
		s.prov = prov
		nbio.dial_poly(srv.ep, &s, proc(op: ^nbio.Operation, s: ^Slot) {
			if op.dial.err != nil { return }
			if nbio_tls.connection_init(&s.conn, s.prov, op.dial.socket, "localhost") != nil {
				nbio.close(op.dial.socket)
				return
			}
			nbio_tls.handshake(&s.conn, proc(conn: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
				s := (^Slot)(ud)
				testing.expect_value(s.t, err, nil)
				if err != nil { nbio_tls.destroy(conn); return }
				nbio_tls.recv(conn, s.rbuf[:], proc(conn: ^nbio_tls.Connection, n: int, err: nbio_tls.Error, ud: rawptr) {
					s := (^Slot)(ud)
					testing.expect_value(s.t, err, nil)
					s.got  = n
					s.done = true
					nbio_tls.destroy(conn)
				}, s, timeout = 2 * time.Second)
			}, s, timeout = 2 * time.Second)
		})
	}

	testing.expect_value(t, nbio.run(), nil)
	for &s in slots {
		testing.expect(t, s.done)
		testing.expect_value(t, string(s.rbuf[:s.got]), "concurrent")
	}
}

run_send_timeout_at_zero_marks_tx_corrupted :: proc(t: ^testing.T, b: Backend) {
	if .Nonblocking not_in b.caps { return }
	testing.set_fail_timeout(t, 15 * time.Second)
	testing.expect_value(t, nbio.acquire_thread_event_loop(), nil)
	defer nbio.release_thread_event_loop()

	srv, srv_ok := test_server_start(t, .Stall_Reads, num_conns = 1, min_ver = _server_min_ver(b))
	if !srv_ok { return }
	defer test_server_destroy(srv)

	prov, extra, ok := _make_prov(t, b, {unsafe_skip_verify = true})
	if !ok { return }
	defer _destroy_prov(b, &prov, extra)

	chunk := make([]byte, 256 * 1024)
	defer delete(chunk)

	Ctx :: struct {
		t:            ^testing.T,
		prov:         nbio_tls.Provider,
		conn:         nbio_tls.Connection,
		chunk:        []byte,
		timed_out:    bool,
		followup_err: nbio_tls.Error,
	}
	ctx := Ctx{t = t, prov = prov, chunk = chunk}

	nbio.dial_poly(srv.ep, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
		if op.dial.err != nil { return }
		if nbio_tls.connection_init(&ctx.conn, ctx.prov, op.dial.socket, "localhost") != nil {
			nbio.close(op.dial.socket)
			return
		}
		nbio_tls.handshake(&ctx.conn, proc(conn: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
			ctx := (^Ctx)(ud)
			testing.expect_value(ctx.t, err, nil)
			if err != nil { nbio_tls.destroy(conn); return }

			// Keep sending until one hits timeout once the send buffer fills.
			_pump :: proc(conn: ^nbio_tls.Connection, _: int, err: nbio_tls.Error, ud: rawptr) {
				ctx := (^Ctx)(ud)
				if err == nbio_tls.Error(nbio_tls.TLS_Error.Timeout) {
					ctx.timed_out = true
					// Follow-up send MUST fail with `TLS_Error.Closed` (TX corrupted), never flush stale ciphertext.
					nbio_tls.send(conn, transmute([]byte)string("after-timeout"), proc(conn: ^nbio_tls.Connection, _: int, err: nbio_tls.Error, ud: rawptr) {
						(^Ctx)(ud).followup_err = err
						nbio_tls.destroy(conn)
					}, ctx, timeout = time.Second)
					return
				}
				if err != nil { nbio_tls.destroy(conn); return }
				nbio_tls.send(conn, ctx.chunk, _pump, ctx, timeout = 20 * time.Millisecond)
			}
			nbio_tls.send(conn, ctx.chunk, _pump, ctx, timeout = 20 * time.Millisecond)
		}, ctx, timeout = 2 * time.Second)
	})

	testing.expect_value(t, nbio.run(), nil)
	testing.expect(t, ctx.timed_out)
	testing.expect_value(t, ctx.followup_err, nbio_tls.Error(nbio_tls.TLS_Error.Closed))
}

run_rx_timeout_not_starved_by_ready_tx :: proc(t: ^testing.T, b: Backend) {
	if .Nonblocking not_in b.caps { return }
	testing.set_fail_timeout(t, 15 * time.Second)
	testing.expect_value(t, nbio.acquire_thread_event_loop(), nil)
	defer nbio.release_thread_event_loop()

	srv, srv_ok := test_server_start(t, .Slow_Drain_No_Reply, num_conns = 1, expect_bytes = 0, delay = 2 * time.Millisecond, min_ver = _server_min_ver(b))
	if !srv_ok { return }
	defer test_server_destroy(srv)

	prov, extra, ok := _make_prov(t, b, {unsafe_skip_verify = true})
	if !ok { return }
	defer _destroy_prov(b, &prov, extra)

	chunk := make([]byte, 32 * 1024)
	defer delete(chunk)

	Ctx :: struct {
		t:            ^testing.T,
		prov:         nbio_tls.Provider,
		conn:         nbio_tls.Connection,
		chunk:        []byte,
		rbuf:         [16]byte,
		rx_done:      bool,
		rx_timed_out: bool,
		tx_sends:     int,
	}
	ctx := Ctx{t = t, prov = prov, chunk = chunk}

	nbio.dial_poly(srv.ep, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
		if op.dial.err != nil { return }
		if nbio_tls.connection_init(&ctx.conn, ctx.prov, op.dial.socket, "localhost") != nil {
			nbio.close(op.dial.socket)
			return
		}
		nbio_tls.handshake(&ctx.conn, proc(conn: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
			ctx := (^Ctx)(ud)
			testing.expect_value(ctx.t, err, nil)
			if err != nil { nbio_tls.destroy(conn); return }

			// Short 20ms recv timeout alongside a continuous TX pump: `tx` keeps completing
			// and becoming writable (regardless of OS loopback buffer size), yet `rx` MUST
			// time out promptly rather than being starved or reset by TX activity.
			nbio_tls.recv(conn, ctx.rbuf[:], proc(conn: ^nbio_tls.Connection, _: int, err: nbio_tls.Error, ud: rawptr) {
				ctx := (^Ctx)(ud)
				ctx.rx_done      = true
				ctx.rx_timed_out = (err == nbio_tls.Error(nbio_tls.TLS_Error.Timeout))
				nbio_tls.destroy(conn)
			}, ctx, timeout = 20 * time.Millisecond)

			_pump :: proc(conn: ^nbio_tls.Connection, _: int, err: nbio_tls.Error, ud: rawptr) {
				ctx := (^Ctx)(ud)
				if ctx.rx_done || err != nil { return }
				ctx.tx_sends += 1
				nbio_tls.send(conn, ctx.chunk, _pump, ctx, timeout = 5 * time.Second)
			}
			nbio_tls.send(conn, ctx.chunk, _pump, ctx, timeout = 5 * time.Second)
		}, ctx, timeout = 2 * time.Second)
	})

	testing.expect_value(t, nbio.run(), nil)
	testing.expect(t, ctx.rx_timed_out)
	testing.expect(t, ctx.tx_sends > 0)
}

run_idle_value_move :: proc(t: ^testing.T, b: Backend) {
	testing.set_fail_timeout(t, 15 * time.Second)
	testing.expect_value(t, nbio.acquire_thread_event_loop(), nil)
	defer nbio.release_thread_event_loop()

	srv, srv_ok := test_server_start(t, .Echo_Clean_Close, num_conns = 1, min_ver = _server_min_ver(b))
	if !srv_ok { return }
	defer test_server_destroy(srv)

	prov, extra, ok := _make_prov(t, b, {unsafe_skip_verify = true})
	if !ok { return }
	defer _destroy_prov(b, &prov, extra)

	Ctx :: struct {
		t:          ^testing.T,
		prov:       nbio_tls.Provider,
		orig_conn:  ^nbio_tls.Connection,
		moved_conn: ^nbio_tls.Connection,
		rbuf:       [64]byte,
		got:        int,
		done:       bool,
	}
	ctx := Ctx{t = t, prov = prov}

	nbio.dial_poly(srv.ep, &ctx, proc(op: ^nbio.Operation, ctx: ^Ctx) {
		testing.expect_value(ctx.t, op.dial.err, nil)
		if op.dial.err != nil { return }

		ctx.orig_conn = new(nbio_tls.Connection)
		if nbio_tls.connection_init(ctx.orig_conn, ctx.prov, op.dial.socket, "localhost") != nil {
			nbio.close(op.dial.socket)
			free(ctx.orig_conn)
			ctx.orig_conn = nil
			return
		}

		nbio_tls.handshake(ctx.orig_conn, proc(conn: ^nbio_tls.Connection, err: nbio_tls.Error, ud: rawptr) {
			ctx := (^Ctx)(ud)
			testing.expect_value(ctx.t, err, nil)
			if err != nil {
				nbio_tls.destroy(conn)
				free(ctx.orig_conn)
				ctx.orig_conn = nil
				return
			}

			nbio_tls.send(conn, transmute([]byte)string("ping"), proc(conn: ^nbio_tls.Connection, n: int, err: nbio_tls.Error, ud: rawptr) {
				ctx := (^Ctx)(ud)
				testing.expect_value(ctx.t, err, nil)
				testing.expect_value(ctx.t, n, 4)
				if err != nil {
					nbio_tls.destroy(conn)
					free(ctx.orig_conn)
					ctx.orig_conn = nil
					return
				}

				nbio_tls.recv(conn, ctx.rbuf[:], proc(conn: ^nbio_tls.Connection, rn: int, rerr: nbio_tls.Error, ud: rawptr) {
					ctx := (^Ctx)(ud)
					testing.expect_value(ctx.t, rerr, nil)
					testing.expect_value(ctx.t, string(ctx.rbuf[:rn]), "ping")
					if rerr != nil {
						nbio_tls.destroy(conn)
						free(ctx.orig_conn)
						ctx.orig_conn = nil
						return
					}

					// Move `Connection` by value onto a heap copy and zero+free the original
					// *inside* the recv completion callback (mimicking `http.connection_detach`).
					ctx.moved_conn = new(nbio_tls.Connection)
					ctx.moved_conn^ = conn^
					conn^ = {}
					free(ctx.orig_conn)
					ctx.orig_conn = nil

					nbio_tls.send(ctx.moved_conn, transmute([]byte)string("pong"), proc(mc: ^nbio_tls.Connection, sn: int, serr: nbio_tls.Error, ud: rawptr) {
						ctx := (^Ctx)(ud)
						testing.expect_value(ctx.t, serr, nil)
						testing.expect_value(ctx.t, sn, 4)
						if serr != nil {
							nbio_tls.destroy(mc)
							free(ctx.moved_conn)
							ctx.moved_conn = nil
							return
						}
						nbio_tls.recv(mc, ctx.rbuf[:], proc(mc: ^nbio_tls.Connection, rn2: int, rerr2: nbio_tls.Error, ud: rawptr) {
							ctx := (^Ctx)(ud)
							testing.expect_value(ctx.t, rerr2, nil)
							ctx.got  = rn2
							ctx.done = true
							nbio_tls.close(mc, proc(mc: ^nbio_tls.Connection, _: nbio_tls.Error, ud: rawptr) {
								ctx := (^Ctx)(ud)
								nbio_tls.destroy(mc)
								free(ctx.moved_conn)
								ctx.moved_conn = nil
							}, ctx)
						}, ctx, timeout = 2 * time.Second)
					}, ctx, timeout = 2 * time.Second)
				}, ctx, timeout = 2 * time.Second)
			}, ctx, timeout = 2 * time.Second)
		}, ctx, timeout = 2 * time.Second)
	})

	testing.expect_value(t, nbio.run(), nil)
	testing.expect(t, ctx.done)
	testing.expect_value(t, string(ctx.rbuf[:ctx.got]), "pong")
	if ctx.orig_conn != nil {
		nbio_tls.destroy(ctx.orig_conn)
		free(ctx.orig_conn)
	}
	if ctx.moved_conn != nil {
		nbio_tls.destroy(ctx.moved_conn)
		free(ctx.moved_conn)
	}
}
