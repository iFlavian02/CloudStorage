#!/usr/bin/env python3
"""Concurrent TCP integration tests for PCSP v1 server (Etapa 2)."""

import socket
import struct
import sys
import threading

PCSP_VERSION = 0x01
PCSP_CHUNK_SIZE = 32768
RESP_GENERIC = 0x80

CMD_REGISTER = 0x01
CMD_LOGIN = 0x02
CMD_LOGOUT = 0x03
CMD_LIST = 0x04
CMD_UPLOAD_INIT = 0x05
CMD_UPLOAD_CHUNK = 0x06
CMD_UPLOAD_FINISH = 0x07
CMD_DOWNLOAD_INIT = 0x08
CMD_DOWNLOAD_CHUNK = 0x09
CMD_DELETE = 0x0A
CMD_SHARE = 0x0B
CMD_UNSHARE = 0x0C
CMD_FILE_INFO = 0x0D
CMD_RECOVER = 0x0E
CMD_PING = 0x0F

STATUS_OK = 0x0000
ERR_INVALID_VERSION = 0x0100
ERR_UNKNOWN_OPCODE = 0x0101
ERR_BAD_PARAMS = 0x0102
ERR_UNAUTHORIZED = 0x0200


def put_str(s: str) -> bytes:
    raw = s.encode("utf-8")
    return struct.pack("!H", len(raw)) + raw


def get_str(buf: bytes, off: int) -> tuple[str, int]:
    (slen,) = struct.unpack_from("!H", buf, off)
    off += 2
    val = buf[off : off + slen].decode("utf-8")
    return val, off + slen


def put_u8(val: int) -> bytes:
    return struct.pack("!B", val)


def put_u32(val: int) -> bytes:
    return struct.pack("!I", val)


def get_u32(buf: bytes, off: int) -> tuple[int, int]:
    (val,) = struct.unpack_from("!I", buf, off)
    return val, off + 4


def put_u64(val: int) -> bytes:
    return struct.pack("!Q", val)


def put_bytes(data: bytes) -> bytes:
    return struct.pack("!I", len(data)) + data


def read_exact(sock: socket.socket, n: int) -> bytes:
    chunks = []
    remaining = n
    while remaining > 0:
        data = sock.recv(remaining)
        if not data:
            raise EOFError(f"Premature EOF with {remaining} bytes remaining")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def send_frame(
    sock: socket.socket,
    opcode: int,
    payload: bytes = b"",
    version: int = PCSP_VERSION,
    status: int = STATUS_OK,
) -> None:
    hdr = struct.pack("!BBHI", version, opcode, status, len(payload))
    sock.sendall(hdr + payload)


def recv_frame(sock: socket.socket) -> tuple[int, int, int, bytes]:
    raw_hdr = read_exact(sock, 8)
    ver, op, status, plen = struct.unpack("!BBHI", raw_hdr)
    payload = read_exact(sock, plen) if plen > 0 else b""
    return ver, op, status, payload


def recv_text(sock: socket.socket) -> tuple[int, str]:
    ver, op, status, payload = recv_frame(sock)
    assert ver == PCSP_VERSION, f"Unexpected response version: {ver:#x}"
    assert op == RESP_GENERIC, f"Unexpected response opcode: {op:#x}"
    msg, off = get_str(payload, 0)
    assert off == len(payload), "Trailing bytes in text response"
    return status, msg


def run_client_suite(
    idx: int,
    host: str,
    port: int,
    barrier: threading.Barrier,
    results: dict,
    errors: list,
) -> None:
    try:
        barrier.wait(timeout=10.0)
        with socket.create_connection((host, port), timeout=5.0) as sock:
            # 1. Invalid protocol version
            send_frame(sock, CMD_PING, b"", version=0x02)
            st, _ = recv_text(sock)
            assert st == ERR_INVALID_VERSION, f"Expected ERR_INVALID_VERSION, got {st:#x}"

            # 2. Unauthenticated CMD_LIST
            send_frame(sock, CMD_LIST, put_str("badtok") + put_str("/"))
            st, msg = recv_text(sock)
            assert st == ERR_UNAUTHORIZED, f"Expected ERR_UNAUTHORIZED, got {st:#x}"
            assert "Autentificare necesara" in msg

            # 3. CMD_PING valid & invalid
            send_frame(sock, CMD_PING, b"")
            st, msg = recv_text(sock)
            assert st == STATUS_OK and msg == "PONG"

            send_frame(sock, CMD_PING, b"extra")
            st, _ = recv_text(sock)
            assert st == ERR_BAD_PARAMS

            # 4. CMD_REGISTER invalid & valid
            send_frame(sock, CMD_REGISTER, put_str("ab") + put_str("password123"))
            st, _ = recv_text(sock)
            assert st == ERR_BAD_PARAMS

            send_frame(sock, CMD_REGISTER, put_str(f"user_{idx}") + put_str("short"))
            st, _ = recv_text(sock)
            assert st == ERR_BAD_PARAMS

            username = f"client_{idx}"
            send_frame(sock, CMD_REGISTER, put_str(username) + put_str("parola_sigura_1"))
            st, msg = recv_text(sock)
            assert st == STATUS_OK and f"user='{username}'" in msg

            # 5. CMD_LOGIN invalid & valid
            send_frame(sock, CMD_LOGIN, put_str("") + put_str("parola_sigura_1"))
            st, _ = recv_text(sock)
            assert st == ERR_BAD_PARAMS

            send_frame(sock, CMD_LOGIN, put_str(username) + put_str("parola_sigura_1"))
            ver, op, st, payload = recv_frame(sock)
            assert ver == PCSP_VERSION and op == RESP_GENERIC and st == STATUS_OK
            token, off = get_str(payload, 0)
            ack, off = get_str(payload, off)
            assert off == len(payload)
            assert len(token) == 32
            assert f"user='{username}'" in ack

            # 6. Wrong token check & unknown opcode
            send_frame(sock, CMD_LIST, put_str("0" * 32) + put_str("/"))
            st, _ = recv_text(sock)
            assert st == ERR_UNAUTHORIZED

            send_frame(sock, 0x7F, b"")
            st, _ = recv_text(sock)
            assert st == ERR_UNKNOWN_OPCODE

            # 7. CMD_LIST valid & invalid
            send_frame(sock, CMD_LIST, put_str(token) + put_str("relative/path"))
            st, _ = recv_text(sock)
            assert st == ERR_BAD_PARAMS

            send_frame(sock, CMD_LIST, put_str(token) + put_str("/docs/../secret"))
            st, _ = recv_text(sock)
            assert st == ERR_BAD_PARAMS

            send_frame(sock, CMD_LIST, put_str(token) + put_str("/docs"))
            st, msg = recv_text(sock)
            assert st == STATUS_OK and "dir='/docs'" in msg

            # 8. CMD_UPLOAD_INIT invalid & valid
            good_sha = "a" * 64
            send_frame(
                sock,
                CMD_UPLOAD_INIT,
                put_str(token) + put_str("../evil.txt") + put_u64(1024) + put_str(good_sha),
            )
            st, _ = recv_text(sock)
            assert st == ERR_BAD_PARAMS

            send_frame(
                sock,
                CMD_UPLOAD_INIT,
                put_str(token) + put_str("doc.bin") + put_u64(0) + put_str(good_sha),
            )
            st, _ = recv_text(sock)
            assert st == ERR_BAD_PARAMS

            send_frame(
                sock,
                CMD_UPLOAD_INIT,
                put_str(token) + put_str("doc.bin") + put_u64(1024) + put_str("zzzz"),
            )
            st, _ = recv_text(sock)
            assert st == ERR_BAD_PARAMS

            send_frame(
                sock,
                CMD_UPLOAD_INIT,
                put_str(token) + put_str(f"file_{idx}.bin") + put_u64(1024) + put_str(good_sha),
            )
            ver, op, st, payload = recv_frame(sock)
            assert ver == PCSP_VERSION and op == RESP_GENERIC and st == STATUS_OK
            transfer_id, off = get_u32(payload, 0)
            chunk_sz, off = get_u32(payload, off)
            ack, off = get_str(payload, off)
            assert off == len(payload)
            assert transfer_id > 0 and chunk_sz == PCSP_CHUNK_SIZE
            assert f"transfer={transfer_id}" in ack

            # 9. CMD_UPLOAD_CHUNK invalid & valid
            send_frame(
                sock,
                CMD_UPLOAD_CHUNK,
                put_str(token) + put_u32(transfer_id + 99999) + put_u32(0) + put_bytes(b"abc"),
            )
            st, _ = recv_text(sock)
            assert st == ERR_BAD_PARAMS

            send_frame(
                sock,
                CMD_UPLOAD_CHUNK,
                put_str(token) + put_u32(transfer_id) + put_u32(0) + put_bytes(b""),
            )
            st, _ = recv_text(sock)
            assert st == ERR_BAD_PARAMS

            chunk_data = bytes([idx & 0xFF]) * 512
            send_frame(
                sock,
                CMD_UPLOAD_CHUNK,
                put_str(token) + put_u32(transfer_id) + put_u32(0) + put_bytes(chunk_data),
            )
            st, msg = recv_text(sock)
            assert st == STATUS_OK and "bytes=512" in msg

            # 10. CMD_UPLOAD_FINISH invalid & valid
            send_frame(sock, CMD_UPLOAD_FINISH, put_str(token) + put_u32(transfer_id + 99999))
            st, _ = recv_text(sock)
            assert st == ERR_BAD_PARAMS

            send_frame(sock, CMD_UPLOAD_FINISH, put_str(token) + put_u32(transfer_id))
            ver, op, st, payload = recv_frame(sock)
            assert ver == PCSP_VERSION and op == RESP_GENERIC and st == STATUS_OK
            file_id, off = get_u32(payload, 0)
            ack, off = get_str(payload, off)
            assert off == len(payload)
            assert file_id > 0 and f"file_id={file_id}" in ack

            # 11. CMD_DOWNLOAD_INIT / CMD_DOWNLOAD_CHUNK / CMD_DELETE / CMD_FILE_INFO / CMD_RECOVER
            for op_code, extra in (
                (CMD_DOWNLOAD_INIT, b""),
                (CMD_DOWNLOAD_CHUNK, put_u32(0)),
                (CMD_DELETE, b""),
                (CMD_FILE_INFO, b""),
                (CMD_RECOVER, b""),
            ):
                send_frame(sock, op_code, put_str(token) + put_u32(0) + extra)
                st, _ = recv_text(sock)
                assert st == ERR_BAD_PARAMS

                send_frame(sock, op_code, put_str(token) + put_u32(file_id) + extra)
                st, msg = recv_text(sock)
                assert st == STATUS_OK and f"file_id={file_id}" in msg

            # 12. CMD_SHARE invalid & valid (perm=1 and perm=2)
            send_frame(
                sock,
                CMD_SHARE,
                put_str(token) + put_u32(file_id) + put_str("peer_user") + put_u8(3),
            )
            st, _ = recv_text(sock)
            assert st == ERR_BAD_PARAMS

            send_frame(
                sock,
                CMD_SHARE,
                put_str(token) + put_u32(file_id) + put_str("peer_user") + put_u8(1),
            )
            st, msg = recv_text(sock)
            assert st == STATUS_OK and "perm=R" in msg

            send_frame(
                sock,
                CMD_SHARE,
                put_str(token) + put_u32(file_id) + put_str("peer_user") + put_u8(2),
            )
            st, msg = recv_text(sock)
            assert st == STATUS_OK and "perm=RW" in msg

            # 13. CMD_UNSHARE invalid & valid
            send_frame(
                sock,
                CMD_UNSHARE,
                put_str(token) + put_u32(file_id) + put_str("x"),
            )
            st, _ = recv_text(sock)
            assert st == ERR_BAD_PARAMS

            send_frame(
                sock,
                CMD_UNSHARE,
                put_str(token) + put_u32(file_id) + put_str("peer_user"),
            )
            st, msg = recv_text(sock)
            assert st == STATUS_OK and "target='peer_user'" in msg

            # 14. CMD_LOGOUT & clean EOF
            send_frame(sock, CMD_LOGOUT, put_str(token))
            st, msg = recv_text(sock)
            assert st == STATUS_OK and "sesiune inchisa" in msg

            eof_data = sock.recv(16)
            assert eof_data == b"", f"Expected EOF after logout, got {eof_data!r}"

            results[idx] = (token, transfer_id, file_id)
    except Exception as exc:
        errors.append((idx, repr(exc)))


def main() -> int:
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8080

    num_clients = 5
    barrier = threading.Barrier(num_clients)
    results: dict[int, tuple[str, int, int]] = {}
    errors: list[tuple[int, str]] = []

    threads = [
        threading.Thread(
            target=run_client_suite,
            args=(i, host, port, barrier, results, errors),
            name=f"client-{i}",
        )
        for i in range(num_clients)
    ]

    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)

    if errors:
        for idx, err in errors:
            print(f"FAIL client {idx}: {err}", file=sys.stderr)
        return 1

    assert len(results) == num_clients, f"Expected {num_clients} results, got {len(results)}"
    tokens = {v[0] for v in results.values()}
    transfers = {v[1] for v in results.values()}
    file_ids = {v[2] for v in results.values()}
    assert len(tokens) == num_clients, f"Duplicate tokens: {tokens}"
    assert len(transfers) == num_clients, f"Duplicate transfer_ids: {transfers}"
    assert len(file_ids) == num_clients, f"Duplicate file_ids: {file_ids}"

    print(
        f"PASS: {num_clients} concurrent clients verified all 15 opcodes "
        f"(tokens={len(tokens)}, transfers={sorted(transfers)}, file_ids={sorted(file_ids)})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
