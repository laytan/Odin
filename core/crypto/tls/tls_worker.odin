#+private
package tls

import "core:net"
import "core:sync"
import "core:sync/chan"

Worker_Op :: enum {
	Transfer,
	Flush_Control,
	Close_Notify,
}

Worker_Req :: struct {
	op:   Worker_Op,
	data: []byte,
}

Worker_Resp :: struct {
	n:   int,
	err: Error,
}

@(require_results)
_socket_send_all :: proc(fd: net.TCP_Socket, data: []byte) -> Error {
	for off := 0; off < len(data); {
		n_sent, send_err := net.send_tcp(fd, data[off:])
		if send_err == .Interrupted {
			continue
		}
		if send_err != nil {
			return send_err
		}
		if n_sent == 0 {
			return net.TCP_Send_Error.Connection_Closed
		}
		off += n_sent
	}
	return nil
}

@(require_results)
_socket_recv_into :: proc(fd: net.TCP_Socket, incoming: ^[dynamic]byte, max_cap := 64 * 1024) -> Error {
	old_len := len(incoming^)
	if old_len >= max_cap {
		return Protocol_Error.Record_Overflow
	}
	target_cap := min(max_cap, max(cap(incoming^), max(16 * 1024, old_len + 16 * 1024)))
	if target_cap > cap(incoming^) {
		reserve(incoming, target_cap) or_return
	}
	read_end := min(max_cap, cap(incoming^))
	non_zero_resize(incoming, read_end) or_return

	for {
		n_read, recv_err := net.recv_tcp(fd, incoming[old_len:read_end])
		if recv_err == .Interrupted {
			continue
		}
		if recv_err != nil {
			resize(incoming, old_len)
			return recv_err
		}
		if n_read == 0 {
			resize(incoming, old_len)
			// If the peer gracefully closes the socket, this will
			// return `(0, nil)`.  Convert it to an error.
			//
			// Note: At the `net.TCP_Socket` level, a graceful
			// close is not an error condition.
			//
			// At the TLS wire protocol level this is always erronous
			// as RFC 9846 6.1. mandates sending a `close_notify` alert.
			return net.TCP_Recv_Error.Connection_Closed
		}
		resize(incoming, old_len + n_read)
		return nil
	}
}

_compact_incoming :: proc(incoming: ^[dynamic]byte, consumed: int) {
	if consumed <= 0 {
		return
	}
	if consumed >= len(incoming^) {
		clear(incoming)
		return
	}
	rem := len(incoming^) - consumed
	copy(incoming[:rem], incoming[consumed:])
	resize(incoming, rem)
}

worker_sender :: proc(socket: ^Socket) {
	defer sync.wait_group_done(&socket._state.done)
	defer chan.close(&socket._state.tx_chan)
	defer chan.close(&socket._state.tx_resp_chan)

	tx_out: [ENGINE_MAX_ENCRYPT_OUT_SIZE]byte = ---
	eng := &socket._state.engine

	resp: Worker_Resp = ---
	for {
		req, ok := chan.recv(socket._state.tx_chan)
		if !ok {
			return
		}

		switch req.op {
		case .Transfer:
		case .Flush_Control:
			_, wire_n, err := engine_encrypt(eng, tx_out[:], nil)
			if err == nil && wire_n > 0 {
				if serr := _socket_send_all(socket.fd, tx_out[:wire_n]); serr != nil {
					socket_set_error(socket, serr)
					return
				}
			}
			if sync.atomic_load_explicit(&eng._phase, .Acquire) == .Failed {
				return
			}
			continue
		case .Close_Notify:
			if engine_needs_tx_flush(eng) {
				if _, wire_n, err := engine_encrypt(eng, tx_out[:], nil); err == nil && wire_n > 0 {
					_ = _socket_send_all(socket.fd, tx_out[:wire_n])
				}
			}
			if wire_n, err := engine_close_notify(eng, tx_out[:]); err == nil && wire_n > 0 {
				_ = _socket_send_all(socket.fd, tx_out[:wire_n])
			}
			return
		}

		n := 0
		for n < len(req.data) {
			plain_n, wire_n, err := engine_encrypt(eng, tx_out[:], req.data[n:])
			if err != nil {
				if engine_needs_tx_flush(eng) {
					if _, alert_n, aerr := engine_encrypt(eng, tx_out[:], nil); aerr == nil && alert_n > 0 {
						_ = _socket_send_all(socket.fd, tx_out[:alert_n])
					}
				}
				socket_set_error(socket, err)
				resp = {n = n, err = err}
				chan.send(socket._state.tx_resp_chan, resp)
				return
			}
			if wire_n > 0 {
				if serr := _socket_send_all(socket.fd, tx_out[:wire_n]); serr != nil {
					socket_set_error(socket, serr)
					resp = {n = n, err = serr}
					chan.send(socket._state.tx_resp_chan, resp)
					return
				}
			}
			n += plain_n
		}

		resp = {n = n, err = nil}
		chan.send(socket._state.tx_resp_chan, resp)
	}
}

worker_receiver :: proc(socket: ^Socket) {
	defer sync.wait_group_done(&socket._state.done)
	defer chan.close(&socket._state.rx_chan)
	defer chan.close(&socket._state.rx_resp_chan)

	decrypted: [TLS13_MAX_RECORD_SIZE]byte
	dec_off, dec_len: int

	eng      := &socket._state.engine
	incoming := &socket._state.rx_incoming
	resp_ch  := socket._state.rx_resp_chan
	resp: Worker_Resp = ---

msg_loop:
	for {
		req, ok := chan.recv(socket._state.rx_chan)
		if !ok {
			return
		}

		assert(req.op == .Transfer)
		assert(len(req.data) > 0)

		if dec_off < dec_len {
			n := copy(req.data, decrypted[dec_off:dec_len])
			dec_off += n
			if dec_off >= dec_len {
				dec_off, dec_len = 0, 0
			}
			resp = {n = n, err = nil}
			chan.send(resp_ch, resp)
			continue
		}

		for {
			status, consumed, plain, err := engine_decrypt(eng, incoming[:])
			switch status {
			case .Ok:
				written := copy(req.data, plain)
				if written < len(plain) {
					dec_len = copy(decrypted[:], plain[written:])
					dec_off = 0
				}
				_compact_incoming(incoming, consumed)
				if engine_needs_tx_flush(eng) {
					_ = chan.try_send(socket._state.tx_chan, Worker_Req{op = .Flush_Control})
				}
				resp = {n = written, err = nil}
				chan.send(resp_ch, resp)
				continue msg_loop

			case .Want_Read:
				_compact_incoming(incoming, consumed)
				if engine_needs_tx_flush(eng) {
					_ = chan.try_send(socket._state.tx_chan, Worker_Req{op = .Flush_Control})
				}
				if rerr := _socket_recv_into(socket.fd, incoming); rerr != nil {
					if rerr == net.TCP_Recv_Error.Timeout || rerr == net.TCP_Recv_Error.Would_Block {
						resp = {n = 0, err = rerr}
						chan.send(resp_ch, resp)
						continue msg_loop
					}
					socket_set_error(socket, rerr)
					return
				}

			case .Want_Write:
				unreachable()

			case .Error:
				_compact_incoming(incoming, consumed)
				if err == Protocol_Error.Close_Notify {
					resp = {n = 0, err = Protocol_Error.Close_Notify}
					chan.send(resp_ch, resp)
					continue msg_loop
				}
				if engine_needs_tx_flush(eng) {
					_ = chan.try_send(socket._state.tx_chan, Worker_Req{op = .Flush_Control})
				}
				socket_set_error(socket, err)
				return
			}
		}
	}
}

worker_send_close_notify :: proc(socket: ^Socket) {
	_ = chan.try_send(socket._state.tx_chan, Worker_Req{op = .Close_Notify})
}
