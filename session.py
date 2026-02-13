import struct
import socket
from enum import Enum, auto
import os
import ipaddress
import selectors


from crypto import (
    generate_keypair,
    serialize_public_key,
    load_public_key,
    derive_shared_secret,
    derive_session_keys,
    compute_finished,
    build_nonce,
    encrypt,
    decrypt,
    load_static_private,
    load_static_public,
    sign_data,
    verify_signature,
)


class Role(Enum):
    CLIENT = auto()
    SERVER = auto()


class Phase(Enum):
    HANDSHAKE = auto()
    DATA = auto()
    CLOSED = auto()


class RecordType(Enum):
    CLIENT_HELLO = 0x01
    SERVER_HELLO = 0x02
    FINISHED = 0x03
    DATA = 0x10
    ALERT = 0xFF


class Session:

    def __init__(self, sock: socket.socket, role: Role):
        self.sock = sock
        self.role = role
        self.phase = Phase.HANDSHAKE

        self.server = None
        self.id = None
        self.assigned_ip = None
        self.handshake_deadline = None

        self.recv_buffer = bytearray()
        self.send_buffer = bytearray()

        self.current_mask = selectors.EVENT_READ

        # ECDH / crypto
        self.private_key = None
        self.peer_public_key = None
        self.client_random = None
        self.server_random = None
        self.transcript = b""
        self.master_secret = None

        self.tx_key = None
        self.rx_key = None
        self.tx_counter = 0
        self.rx_counter = 0

        if self.role == Role.CLIENT:
            self.tx_prefix = b"CLNT"
            self.rx_prefix = b"SRVR"
            self.server_static_public = load_static_public("server_static_public.pem")
            self._start_client_handshake()
        else:
            self.tx_prefix = b"SRVR"
            self.rx_prefix = b"CLNT"
            self.static_private = load_static_private("server_static_private.pem")

    # ================= LOGGING =================

    def log(self, level, msg):
        print(f"[{level}] [Session {self.id}] {msg}")

    # ================= EVENT ENTRY =================

    def handle_event(self, mask):
        if mask & selectors.EVENT_READ:
            self._on_readable()
        if mask & selectors.EVENT_WRITE:
            self._on_writable()

    # ================= SOCKET IO =================

    def _on_readable(self):
        try:
            data = self.sock.recv(4096)
        except:
            self.terminate("Socket read error")
            return

        if not data:
            self.terminate("Peer closed connection")
            return

        self.recv_buffer += data
        self._process_buffer()

    def _on_writable(self):
        if not self.send_buffer:
            return

        try:
            sent = self.sock.send(self.send_buffer)
            self.send_buffer = self.send_buffer[sent:]
        except:
            self.terminate("Socket write error")
            return

        if not self.send_buffer:
            self._update_selector_events(want_write=False)

    # ================= FRAME PARSER =================

    def _process_buffer(self):
        while True:
            if len(self.recv_buffer) < 5:
                return

            rtype_val, length = struct.unpack("!BI", self.recv_buffer[:5])

            if len(self.recv_buffer) < 5 + length:
                return

            payload = bytes(self.recv_buffer[5:5+length])
            del self.recv_buffer[:5+length]

            try:
                rtype = RecordType(rtype_val)
            except:
                self.terminate("Invalid record type")
                return

            if self.phase == Phase.HANDSHAKE:
                self._process_handshake(rtype, payload)
            elif self.phase == Phase.DATA:
                self._process_data(rtype, payload)

    # ================= HANDSHAKE =================

    def _start_client_handshake(self):
        self.private_key, pub = generate_keypair()
        client_pub = serialize_public_key(pub)
        self.client_random = os.urandom(32)

        payload = self.client_random + client_pub
        self.transcript += payload
        self._queue_record(RecordType.CLIENT_HELLO, payload)

    def _process_handshake(self, rtype, payload):

        if self.role == Role.SERVER:

            if rtype == RecordType.CLIENT_HELLO:
                self.log("INFO", "Received CLIENT_HELLO")
                self.transcript += payload
                self.client_random = payload[:32]
                client_pub = payload[32:]
                self.peer_public_key = load_public_key(client_pub)

                self.private_key, pub = generate_keypair()
                server_pub = serialize_public_key(pub)
                self.server_random = os.urandom(32)

                signature = sign_data(self.static_private, server_pub)
                server_payload = self.server_random + server_pub + signature

                self.transcript += server_payload
                self._queue_record(RecordType.SERVER_HELLO, server_payload)

                shared = derive_shared_secret(self.private_key, self.peer_public_key)

                master, c2s, s2c = derive_session_keys(
                    shared, self.client_random, self.server_random
                )

                self.master_secret = master
                self.tx_key = s2c
                self.rx_key = c2s

            elif rtype == RecordType.FINISHED:
                expected = compute_finished(self.master_secret, self.transcript)
                if payload != expected:
                    self.terminate("Finished verification failed")
                    return

                self._handshake_complete()

        else:
            if rtype == RecordType.SERVER_HELLO:
                self.transcript += payload
                self.server_random = payload[:32]
                server_pub = payload[32:64]
                signature = payload[64:]

                try:
                    verify_signature(self.server_static_public, signature, server_pub)
                except:
                    self.terminate("Server signature invalid")
                    return

                self.peer_public_key = load_public_key(server_pub)

                shared = derive_shared_secret(self.private_key, self.peer_public_key)

                master, c2s, s2c = derive_session_keys(
                    shared, self.client_random, self.server_random
                )

                self.master_secret = master
                self.tx_key = c2s
                self.rx_key = s2c

                finished = compute_finished(self.master_secret, self.transcript)
                self._queue_record(RecordType.FINISHED, finished)

                self._handshake_complete()

    def _handshake_complete(self):
        if self.role == Role.SERVER:
            ip = self.server.allocate_ip()
            if not ip:
                self.terminate("No IP available")
                return

            self.assigned_ip = ip
            self.server.register_ip(self, ip)
            self.server.handshake_sessions.discard(self)

            self.log("INFO", f"Handshake complete, assigned IP {ip}")

        self.private_key = None
        self.phase = Phase.DATA

    # ================= DATA =================

    def send_encrypted(self, data: bytes):
        if self.phase != Phase.DATA:
            return

        if self.tx_counter >= (2**64 - 1):
            self.terminate("TX counter overflow")
            return

        nonce = build_nonce(self.tx_prefix, self.tx_counter)
        aad = struct.pack("!B", RecordType.DATA.value)

        ciphertext = encrypt(self.tx_key, nonce, data, aad)
        self.tx_counter += 1

        self._queue_record(RecordType.DATA, ciphertext)

    def _process_data(self, rtype, payload):
        if rtype == RecordType.ALERT:
            self.terminate("Peer sent alert")
            return

        if rtype != RecordType.DATA:
            self.terminate("Unexpected record type")
            return

        nonce = build_nonce(self.rx_prefix, self.rx_counter)
        aad = struct.pack("!B", RecordType.DATA.value)

        try:
            plaintext = decrypt(self.rx_key, nonce, payload, aad)
        except:
            self.terminate("Decryption failed")
            return

        self.rx_counter += 1

        if self.role == Role.SERVER:
            if len(plaintext) < 20:
                self.terminate("Invalid IP packet")
                return

            src_ip = ".".join(map(str, plaintext[12:16]))
            dst_ip = ".".join(map(str, plaintext[16:20]))

            if src_ip != self.assigned_ip:
                self.terminate("IP spoof attempt")
                return

            if ipaddress.ip_address(dst_ip) not in self.server.overlay_network:
                self.terminate("Destination outside overlay")
                return

            self.server.inject_to_tun(plaintext)

    # ================= SEND QUEUE =================

    def _queue_record(self, rtype: RecordType, payload: bytes):
        header = struct.pack("!BI", rtype.value, len(payload))
        self.send_buffer += header + payload
        self._update_selector_events(want_write=True)

    def _update_selector_events(self, want_write: bool):
        if self.phase == Phase.CLOSED:
            return

        mask = selectors.EVENT_READ
        if want_write:
            mask |= selectors.EVENT_WRITE

        if mask == self.current_mask:
            return

        self.current_mask = mask

        try:
            self.server.selector.modify(self.sock, mask, self)
        except:
            self.terminate("Selector modify failed")

    # ================= TERMINATION =================

    def terminate(self, reason):
        if self.phase == Phase.CLOSED:
            return

        self.log("ERROR", reason)

        if self.phase == Phase.HANDSHAKE:
            self.server.handshake_sessions.discard(self)

        self.phase = Phase.CLOSED

        try:
            self.sock.close()
        except:
            pass

        if self.server:
            self.server.unregister_session(self)
