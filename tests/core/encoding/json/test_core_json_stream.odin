package test_core_json

import "core:bytes"
import "core:encoding/json"
import "core:io"
import "core:mem"
import "core:strings"
import "core:testing"

@(private="file")
Chunked_Stream :: struct {
	data:       []byte,
	pos:        int,
	max_read:   int,
	fail_at:    int,
	fail_err:   io.Error,
	seek_fail:  io.Error,
	can_seek:   bool,
}

@(private="file")
chunked_stream :: proc(s: ^Chunked_Stream) -> io.Stream {
	return {
		data = s,
		procedure = proc(stream_data: rawptr, mode: io.Stream_Mode, p: []byte, offset: i64, whence: io.Seek_From) -> (i64, io.Error) {
			s := (^Chunked_Stream)(stream_data)
			switch mode {
			case .Read:
				if s.fail_at >= 0 && s.pos >= s.fail_at {
					return 0, s.fail_err
				}
				if s.pos >= len(s.data) {
					return 0, .EOF
				}
				avail := len(s.data) - s.pos
				limit := min(len(p), avail)
				if s.max_read > 0 {
					limit = min(limit, s.max_read)
				}
				if s.fail_at >= 0 && s.pos + limit > s.fail_at {
					limit = max(0, s.fail_at - s.pos)
					if limit == 0 {
						return 0, s.fail_err
					}
				}
				n := copy(p[:limit], s.data[s.pos:s.pos+limit])
				s.pos += n
				return i64(n), nil

			case .Seek:
				if !s.can_seek {
					return 0, .Unsupported
				}
				if s.seek_fail != nil && (offset != 0 || whence != .Current) {
					return 0, s.seek_fail
				}
				new_pos: i64
				switch whence {
				case .Start:   new_pos = offset
				case .Current: new_pos = i64(s.pos) + offset
				case .End:     new_pos = i64(len(s.data)) + offset
				case:          return 0, .Invalid_Whence
				}
				if new_pos < 0 || new_pos > i64(len(s.data)) {
					return 0, .Invalid_Offset
				}
				s.pos = int(new_pos)
				return new_pos, nil

			case .Query:
				modes := io.Stream_Mode_Set{.Read, .Query}
				if s.can_seek {
					modes += {.Seek}
				}
				return io.query_utility(modes)

			case .Read_At, .Write, .Write_At, .Flush, .Close, .Destroy, .Size:
				return 0, .Unsupported
			}
			return 0, .Unsupported
		},
	}
}

@(test)
test_unmarshal_from_reader_boundaries :: proc(t: ^testing.T) {
	Payload :: struct {
		id:      int,
		ok:      bool,
		ratio:   f64,
		name:    string,
		tags:    []string,
		meta:    map[string]int,
		ignored: int,
	}

	raw := "\xef\xbb\xbf" + `{
		// single-line comment before value
		"id": -123456,
		/* multi-line
		   comment with ** and brackets [] {} */
		"ok": true,
		"ratio": 1.25e+2,
		"name": "héllo 🌍 \u0041\n\"world\"",
		"tags": ["alpha", "beta", "gamma"],
		"meta": {"one": 1, "two": 2},
		"extra": {"nested": [1, 2, {"deep": "skip me"}]},
	}`

	for chunk_size in ([?]int{1, 2, 3, 7, 64, 4096}) {
		for flags in ([?]json.Unmarshal_Flags{{}, {.Skip_Validation}, {.Reserve_Maps}}) {
			track: mem.Tracking_Allocator
			mem.tracking_allocator_init(&track, context.allocator)
			defer mem.tracking_allocator_destroy(&track)
			track.bad_free_callback = mem.tracking_allocator_bad_free_callback_add_to_array
			alloc := mem.tracking_allocator(&track)

			cs := Chunked_Stream{
				data     = transmute([]byte)raw,
				max_read = chunk_size,
				fail_at  = -1,
				can_seek = true,
			}
			dst: Payload
			err := json.unmarshal_from_reader(chunked_stream(&cs), &dst, spec = .JSON5, allocator = alloc, flags = flags)
			testing.expectf(t, err == nil, "chunk=%d flags=%v: unexpected err=%v", chunk_size, flags, err)
			testing.expect_value(t, dst.id, -123456)
			testing.expect_value(t, dst.ok, true)
			testing.expect_value(t, dst.ratio, 125.0)
			testing.expect_value(t, dst.name, "héllo 🌍 A\n\"world\"")
			testing.expect_value(t, len(dst.tags), 3)
			if len(dst.tags) == 3 {
				testing.expect_value(t, dst.tags[0], "alpha")
				testing.expect_value(t, dst.tags[1], "beta")
				testing.expect_value(t, dst.tags[2], "gamma")
			}
			testing.expect_value(t, dst.meta["one"], 1)
			testing.expect_value(t, dst.meta["two"], 2)

			delete(dst.name, alloc)
			for tag in dst.tags { delete(tag, alloc) }
			delete(dst.tags, alloc)
			for k in dst.meta { delete(k, alloc) }
			delete(dst.meta)

			testing.expect_value(t, len(track.allocation_map), 0)
			testing.expect_value(t, len(track.bad_free_array), 0)
		}
	}
}

@(test)
test_unmarshal_from_reader_zero_alloc_and_large :: proc(t: ^testing.T) {
	Scalar_Payload :: struct {
		a:     int,
		b:     bool,
		c:     [3]f32,
		extra: Maybe(int),
	}

	// Non-allocating target within 4 KiB stack window performs 0 heap allocations, even with validation and unions.
	{
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		defer mem.tracking_allocator_destroy(&track)
		alloc := mem.tracking_allocator(&track)

		cs := Chunked_Stream{
			data     = transmute([]byte)string(`{"a": 42, "b": true, "c": [1.5, 2.5, 3.5], "extra": 7, "unknown": [1,2,3]}`),
			max_read = 3,
			fail_at  = -1,
			can_seek = true,
		}
		dst: Scalar_Payload
		err := json.unmarshal_from_reader(chunked_stream(&cs), &dst, spec = .JSON, allocator = alloc)
		testing.expect_value(t, err, nil)
		testing.expect_value(t, dst.a, 42)
		testing.expect_value(t, dst.b, true)
		testing.expect_value(t, dst.c, [3]f32{1.5, 2.5, 3.5})
		testing.expect_value(t, dst.extra, Maybe(int)(7))
		testing.expect_value(t, track.total_allocation_count, 0)
	}

	// Large >4 KiB token + >4 KiB document forcing buffer growth and seek-backed restores.
	{
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		defer mem.tracking_allocator_destroy(&track)
		track.bad_free_callback = mem.tracking_allocator_bad_free_callback_add_to_array
		alloc := mem.tracking_allocator(&track)

		big_str := strings.repeat("x", 6000, context.temp_allocator)
		big_key := strings.repeat("k", 300, context.temp_allocator)
		body := strings.concatenate({
			`{"arr":[1,2,3,4], "big":"`, big_str,
			`", "`, big_key, `": 99, "arr2":[10, 20], "u": {"tag": "long_branch", "val": "`, big_str, `"}}`,
		}, context.temp_allocator)

		Branch_A :: struct { num: int }
		Branch_B :: struct { tag: string, val: string }
		Large_Doc :: struct {
			arr:  []int,
			big:  string,
			arr2: []int,
			u:    union { Branch_A, Branch_B },
		}

		r: bytes.Reader
		s := bytes.reader_init(&r, transmute([]byte)body)
		dst: Large_Doc
		err := json.unmarshal_from_reader(s, &dst, spec = .JSON, allocator = alloc, flags = {.Allow_Duplicate_Fields, .Reserve_Maps})
		testing.expect_value(t, err, nil)
		testing.expect_value(t, len(dst.arr), 4)
		testing.expect_value(t, dst.big, big_str)
		testing.expect_value(t, len(dst.arr2), 2)
		testing.expect_value(t, dst.arr2[1], 20)
		b, is_b := dst.u.(Branch_B)
		testing.expect(t, is_b)
		if is_b {
			testing.expect_value(t, b.tag, "long_branch")
			testing.expect_value(t, b.val, big_str)
			delete(b.tag, alloc)
			delete(b.val, alloc)
		}
		delete(dst.arr, alloc)
		delete(dst.arr2, alloc)
		delete(dst.big, alloc)

		testing.expect_value(t, len(track.allocation_map), 0)
		testing.expect_value(t, len(track.bad_free_array), 0)
	}
}

@(test)
test_unmarshal_from_reader_specs_and_errors :: proc(t: ^testing.T) {
	// Non-zero initial stream offset.
	{
		r: bytes.Reader
		s := bytes.reader_init(&r, transmute([]byte)string(`GARBAGE{"x":99}`))
		_, serr := io.seek(s, 7, .Start)
		testing.expect_value(t, serr, nil)
		out: struct { x: int }
		err := json.unmarshal_from_reader(s, &out, spec = .JSON)
		testing.expect_value(t, err, nil)
		testing.expect_value(t, out.x, 99)
	}

	// MJSON implicit root + synthetic newline commas + line comments + trailing NULs across chunks.
	{
		mjson := "a = 1 // comment\nb = \"hi\"\nc = [1\n2\n3]\x00\x00"
		cs := Chunked_Stream{
			data     = transmute([]byte)mjson,
			max_read = 2,
			fail_at  = -1,
			can_seek = true,
		}
		out: struct { a: int, b: string, c: []int }
		err := json.unmarshal_from_reader(chunked_stream(&cs), &out, spec = .MJSON)
		testing.expect_value(t, err, nil)
		testing.expect_value(t, out.a, 1)
		testing.expect_value(t, out.b, "hi")
		testing.expect_value(t, len(out.c), 3)
		delete(out.b)
		delete(out.c)
	}

	// Non-seekable stream is rejected with .Invalid_Parameter.
	{
		cs := Chunked_Stream{
			data     = transmute([]byte)string(`{"x":1}`),
			fail_at  = -1,
			can_seek = false,
		}
		out: struct { x: int }
		err := json.unmarshal_from_reader(chunked_stream(&cs), &out)
		testing.expect_value(t, err, json.Unmarshal_Data_Error.Invalid_Parameter)
	}

	// Mid-stream read error surfaces as IO_Error without leaking partial allocations or error fields.
	{
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		defer mem.tracking_allocator_destroy(&track)
		track.bad_free_callback = mem.tracking_allocator_bad_free_callback_add_to_array
		alloc := mem.tracking_allocator(&track)

		cs := Chunked_Stream{
			data     = transmute([]byte)string(`{"items":["hello", "world", "more"]}`),
			max_read = 4,
			fail_at  = 18,
			fail_err = .Closed,
			can_seek = true,
		}
		out: struct { items: []string }
		err := json.unmarshal_from_reader(chunked_stream(&cs), &out, spec = .JSON, allocator = alloc)
		testing.expect_value(t, err, json.IO_Error{.Closed})
		testing.expect_value(t, len(track.allocation_map), 0)
		testing.expect_value(t, len(track.bad_free_array), 0)
	}

	// Unknown_Field_Error / Unsupported_Type_Error clear token.text so nothing dangles into stack buffer.
	{
		r: bytes.Reader
		s := bytes.reader_init(&r, transmute([]byte)string(`{"nope": 1}`))
		out: struct { ok: int }
		err := json.unmarshal_from_reader(s, &out, spec = .JSON, flags = {.Disallow_Unknown_Fields})
		uerr, is_unk := err.(json.Unknown_Field_Error)
		testing.expect(t, is_unk)
		if is_unk {
			testing.expect_value(t, uerr.field, "nope")
			testing.expect_value(t, uerr.token.text, "")
			testing.expect_value(t, uerr.token.kind, json.Token_Kind.String)
			delete(uerr.field)
		}
	}
}
