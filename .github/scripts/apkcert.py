import hashlib
import struct
import sys


def u32(b, o):
    return struct.unpack_from('<I', b, o)[0]


def u64(b, o):
    return struct.unpack_from('<Q', b, o)[0]


def certs_of(path):
    d = open(path, 'rb').read()
    i = d.rfind(b'PK\x05\x06')
    if i < 0:
        raise SystemExit('no EOCD')
    cd_off = u32(d, i + 16)
    if d[cd_off - 16:cd_off] != b'APK Sig Block 42':
        raise SystemExit('no signing block (v1-only or unsigned)')
    size = u64(d, cd_off - 24)
    start = cd_off - size - 8
    pos = start + 8
    end = cd_off - 24
    out = []
    names = {0x7109871a: 'v2', 0xf05368c0: 'v3', 0x1b93ad61: 'v3.1'}
    while pos < end:
        ln = u64(d, pos)
        pid = u32(d, pos + 8)
        val = d[pos + 12:pos + 8 + ln]
        pos += 8 + ln
        if pid not in names:
            continue
        seq_len = u32(val, 0)
        so = 4
        while so < 4 + seq_len:
            sl = u32(val, so)
            signer = val[so + 4:so + 4 + sl]
            so += 4 + sl
            sdl = u32(signer, 0)
            sd = signer[4:4 + sdl]
            dl = u32(sd, 0)
            co = 4 + dl
            cl = u32(sd, co)
            certs = sd[co + 4:co + 4 + cl]
            p = 0
            while p < cl:
                clen = u32(certs, p)
                der = certs[p + 4:p + 4 + clen]
                p += 4 + clen
                out.append((names[pid], hashlib.sha256(der).hexdigest()))
    return out


if __name__ == '__main__':
    for scheme, fp in certs_of(sys.argv[1]):
        print(scheme, fp)
