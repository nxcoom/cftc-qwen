#!/usr/bin/env python3
"""Minimal capnp message builder/reader for the argotunnel RPC subset.

Only single-segment unpacked messages are produced, matching the C client's
capnp_minimal reader. Layouts follow capnp's rpc.capnp and cf-tunnel's
tunnelrpc.capnp / quic_metadata_protocol.capnp schemas.
"""
import struct


def _ptr_struct(off_words, data_words, ptr_count):
    return struct.pack('<II', (off_words << 2) & 0xffffffff,
                       data_words | (ptr_count << 16))


def _ptr_list(off_words, elem_size, count):
    return struct.pack('<II', ((off_words << 2) | 1) & 0xffffffff,
                       elem_size | (count << 3))


class Builder:
    def __init__(self):
        self.buf = bytearray()

    def alloc(self, words):
        while len(self.buf) % 8:
            self.buf.append(0)
        off = len(self.buf)
        self.buf.extend(b'\0' * (words * 8))
        return off

    def struct_ptr(self, ptr_off, struct_off, data_words, ptr_count):
        delta = (struct_off - ptr_off - 8) // 8
        self.buf[ptr_off:ptr_off + 8] = _ptr_struct(delta, data_words, ptr_count)

    def list_ptr(self, ptr_off, list_off, elem_size, count):
        delta = (list_off - ptr_off - 8) // 8
        self.buf[ptr_off:ptr_off + 8] = _ptr_list(delta, elem_size, count)

    def text(self, ptr_off, value):
        if isinstance(value, str):
            value = value.encode()
        data = value + b'\0'
        off = self.alloc((len(data) + 7) // 8)
        self.buf[off:off + len(data)] = data
        self.list_ptr(ptr_off, off, 2, len(data))

    def data(self, ptr_off, value):
        off = self.alloc((len(value) + 7) // 8)
        self.buf[off:off + len(value)] = value
        self.list_ptr(ptr_off, off, 2, len(value))

    def u16(self, off, v):
        self.buf[off:off + 2] = struct.pack('<H', v)

    def u32(self, off, v):
        self.buf[off:off + 4] = struct.pack('<I', v)

    def i32(self, off, v):
        self.buf[off:off + 4] = struct.pack('<i', v)

    def u64(self, off, v):
        self.buf[off:off + 8] = struct.pack('<Q', v)

    def finalize(self):
        while len(self.buf) % 8:
            self.buf.append(0)
        words = len(self.buf) // 8
        return struct.pack('<II', 0, words) + bytes(self.buf)


def message_size(data):
    if len(data) < 8:
        return 0
    seg_count, seg_words = struct.unpack('<II', data[:8])
    if seg_count != 0:
        return 0
    total = 8 + seg_words * 8
    return total if total <= len(data) else 0


def read_struct_ptr(data, ptr_off):
    lo, hi = struct.unpack('<II', data[ptr_off:ptr_off + 8])
    if lo == 0 and hi == 0:
        return None
    assert lo & 3 == 0, 'not a struct pointer'
    off_words = struct.unpack('<i', struct.pack('<I', lo))[0] >> 2
    off = ptr_off + 8 + off_words * 8
    return off, hi & 0xffff, hi >> 16


def read_text(data, ptr_off):
    lo, hi = struct.unpack('<II', data[ptr_off:ptr_off + 8])
    if lo == 0 and hi == 0:
        return ''
    assert lo & 3 == 1 and hi & 7 == 2
    off_words = struct.unpack('<i', struct.pack('<I', lo))[0] >> 2
    count = hi >> 3
    off = ptr_off + 8 + off_words * 8
    return data[off:off + count - 1].decode(errors='replace')


def read_data(data, ptr_off):
    lo, hi = struct.unpack('<II', data[ptr_off:ptr_off + 8])
    if lo == 0 and hi == 0:
        return b''
    off_words = struct.unpack('<i', struct.pack('<I', lo))[0] >> 2
    count = hi >> 3
    off = ptr_off + 8 + off_words * 8
    return bytes(data[off:off + count])


# --- registration (RegistrationServer.registerConnection call) ---------------

REGISTRATION_SERVER_IID = 0xf71695ec7fe85497
CONFIG_MANAGER_IID = 0xb48edfbdaa25db04
SESSION_MANAGER_IID = 0x839445a59fb01686


def register_call(answer_id, conn_index, account, secret, tunnel_id, client_id,
                  version='test', arch='linux', features=('allow_remote_config',),
                  previous_attempts=0):
    b = Builder()
    rp = b.alloc(1)
    msg = b.alloc(2)
    b.struct_ptr(rp, msg, 1, 1)
    b.u16(msg, 2)  # Message.which = call
    call = b.alloc(6)
    b.struct_ptr(msg + 8, call, 3, 3)
    b.u32(call, answer_id)
    b.u16(call + 4, 0)
    b.u64(call + 8, REGISTRATION_SERVER_IID)
    b.u16(call + 16, 0)  # methodId = registerConnection
    call_ptrs = call + 24
    target = b.alloc(2)
    b.struct_ptr(call_ptrs, target, 1, 1)
    b.u16(target + 4, 1)  # MessageTarget.which = importedCap
    b.u32(target, 1)
    pa = b.alloc(2)
    b.struct_ptr(target + 8, pa, 1, 1)  # sendResultsTo = caller
    payload = b.alloc(2)
    b.struct_ptr(call_ptrs + 8, payload, 0, 2)
    params = b.alloc(4)
    b.struct_ptr(payload, params, 1, 3)
    b.buf[params] = conn_index
    params_ptrs = params + 8
    ta = b.alloc(2)
    b.struct_ptr(params_ptrs, ta, 0, 2)
    b.text(ta, account)
    b.data(ta + 8, secret)
    b.data(params_ptrs + 8, tunnel_id)
    co = b.alloc(3)
    b.struct_ptr(params_ptrs + 16, co, 1, 2)
    b.buf[co + 1] = 0  # compressionQuality
    b.buf[co + 2] = previous_attempts
    ci = b.alloc(4)
    b.struct_ptr(co + 8, ci, 0, 4)
    b.data(ci, client_id)
    # features: List(Text)
    fl = b.alloc(len(features))
    b.list_ptr(ci + 8, fl, 6, len(features))
    for i, f in enumerate(features):
        b.text(fl + i * 8, f)
    b.text(ci + 16, version)
    b.text(ci + 24, arch)
    return b.finalize()


def registration_reply(answer_id=1, duplicate=False, location='sin01'):
    """Return message: results -> ConnectionResponse.connectionDetails."""
    b = Builder()
    rp = b.alloc(1)
    msg = b.alloc(2)   # Message: 1 data word (which) + 1 ptr
    b.struct_ptr(rp, msg, 1, 1)
    b.u16(msg, 3)      # Message.which = return
    ret = b.alloc(2)   # Return: 1 data word (answerId + which) + 1 ptr
    b.struct_ptr(msg + 8, ret, 1, 1)
    b.u32(ret, answer_id)
    b.u16(ret + 6, 0)  # Return.which = results
    payload = b.alloc(2)
    b.struct_ptr(ret + 8, payload, 0, 1)
    results = b.alloc(2)
    b.struct_ptr(payload, results, 0, 1)
    cr = b.alloc(2)
    b.struct_ptr(results, cr, 1, 1)
    if duplicate:
        b.u16(cr, 0)  # ConnectionResponse.which = error
        err = b.alloc(2)
        b.struct_ptr(cr + 8, err, 1, 1)
        b.buf[err + 8] = 1  # shouldRetry
        b.text(err + 8 + 8, 'EDUPCONN')
        # fix: error struct is 1 data word (retryAfter i64) + 1 ptr (cause)
        # shouldRetry is bit in data word byte 8
    else:
        b.u16(cr, 1)  # connectionDetails
        det = b.alloc(2)
        b.struct_ptr(cr + 8, det, 1, 2)
        b.buf[det] = 1  # tunnelIsRemotelyManaged
        b.data(det + 8, b'\x11' * 16)
        b.text(det + 16, location)
    return b.finalize()


def bootstrap_call(answer_id=0):
    b = Builder()
    rp = b.alloc(1)
    msg = b.alloc(2)
    b.struct_ptr(rp, msg, 1, 1)
    b.u16(msg, 8)  # Message.which = bootstrap
    boot = b.alloc(2)
    b.struct_ptr(msg + 8, boot, 1, 1)
    b.u32(boot, answer_id)
    return b.finalize()


def update_configuration_call(answer_id, version, config_json):
    b = Builder()
    rp = b.alloc(1)
    msg = b.alloc(2)
    b.struct_ptr(rp, msg, 1, 1)
    b.u16(msg, 2)
    call = b.alloc(6)
    b.struct_ptr(msg + 8, call, 3, 3)
    b.u32(call, answer_id)
    b.u16(call + 4, 0)
    b.u64(call + 8, CONFIG_MANAGER_IID)
    b.u16(call + 16, 0)
    call_ptrs = call + 24
    target = b.alloc(2)
    b.struct_ptr(call_ptrs, target, 1, 1)
    b.u16(target + 4, 1)
    b.u32(target, 0)  # bootstrap cap
    pa = b.alloc(2)
    b.struct_ptr(target + 8, pa, 1, 1)
    payload = b.alloc(2)
    b.struct_ptr(call_ptrs + 8, payload, 0, 2)
    params = b.alloc(2)
    b.struct_ptr(payload, params, 1, 1)
    b.i32(params, version)
    b.data(params + 8, config_json.encode())
    return b.finalize()


def connect_request(dest, conn_type, metadata):
    """quic_metadata_protocol.capnp ConnectRequest."""
    b = Builder()
    rp = b.alloc(1)
    root = b.alloc(3)  # 1 data word (type) + 2 pointers (dest, metadata)
    b.struct_ptr(rp, root, 1, 2)
    b.text(root + 8, dest)
    b.u16(root, conn_type)
    if metadata:
        lst = b.alloc(1 + len(metadata) * 2)
        # INLINE_COMPOSITE: tag offset field = element count; list pointer
        # upper bits = word count (excluding tag)
        b.struct_ptr(lst, lst + 8 + len(metadata) * 8, 0, 2)  # tag word
        b.list_ptr(root + 16, lst, 7, len(metadata) * 2)
        for i, (k, v) in enumerate(metadata):
            elem = lst + 8 + i * 16
            b.text(elem, k)
            b.text(elem + 8, v)
    return b.finalize()


def parse_connect_response(data):
    """Returns (error, {key: value})."""
    assert message_size(data) == len(data)
    body = data[8:]
    root, dw, pc = read_struct_ptr(body, 0)
    error = read_text(body, root + dw * 8)
    lo, hi = struct.unpack('<II', body[root + dw * 8 + 8:root + dw * 8 + 16])
    meta = {}
    if lo or hi:
        off_words = struct.unpack('<i', struct.pack('<I', lo))[0] >> 2
        lst = root + dw * 8 + 8 + 8 + off_words * 8
        tag_lo, tag_hi = struct.unpack('<II', body[lst:lst + 8])
        count = tag_lo >> 2
        edw, epc = tag_hi & 0xffff, tag_hi >> 16
        for i in range(count):
            elem = lst + 8 + i * (edw + epc) * 8
            k = read_text(body, elem + edw * 8)
            v = read_text(body, elem + edw * 8 + 8)
            meta[k] = v
    return error, meta


def parse_update_configuration_reply(data):
    body = data[8:]
    root, dw, pc = read_struct_ptr(body, 0)
    msg_which = struct.unpack('<H', body[root:root + 2])[0]
    ret = root + dw * 8
    ret_off, rdw, rpc = read_struct_ptr(body, ret)
    answer_id = struct.unpack('<I', body[ret_off:ret_off + 4])[0]
    which = struct.unpack('<H', body[ret_off + 6:ret_off + 8])[0]
    if msg_which != 3 or which != 0:
        return answer_id, None, 'exception'
    payload, pdw, ppc = read_struct_ptr(body, ret_off + rdw * 8)
    results, sdw, spc = read_struct_ptr(body, payload)
    version = struct.unpack('<i', body[results:results + 4])[0]
    err = read_text(body, results + sdw * 8)
    return answer_id, version, err