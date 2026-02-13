import socket
import selectors
import time
import ipaddress
import collections

from tun import TUNInterface
from session import Session, Role, Phase

LISTEN_IP = "0.0.0.0"
LISTEN_PORT = 5555

TUN_NAME = "tun0"
TUN_IP = "10.8.0.1/24"
MTU = 1400

HANDSHAKE_TIMEOUT = 10
MAX_HANDSHAKES = 50


class VPNServer:

    def __init__(self):
        self.selector = selectors.DefaultSelector()

        self.overlay_network = ipaddress.ip_network("10.8.0.0/24")

        self.tun = TUNInterface(TUN_NAME, TUN_IP, mtu=MTU)
        self.selector.register(self.tun.fd, selectors.EVENT_READ, self)

        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((LISTEN_IP, LISTEN_PORT))
        self.listener.listen()
        self.listener.setblocking(False)

        self.selector.register(self.listener, selectors.EVENT_READ, self)

        self.sessions_by_socket = {}
        self.sessions_by_ip = {}

        self.session_counter = 0
        self.handshake_sessions = set()

        self.available_ips = self._build_ip_pool()

    # ---------------- IP POOL ----------------

    def _build_ip_pool(self):
        hosts = [str(ip) for ip in self.overlay_network.hosts() if str(ip) != "10.8.0.1"]
        return collections.deque(sorted(hosts))

    def allocate_ip(self):
        if not self.available_ips:
            return None
        return self.available_ips.popleft()

    def release_ip(self, ip):
        if ip:
            self.available_ips.append(ip)

    # ---------------- EVENT LOOP ----------------

    def run(self):
        print("[*] Multi-client VPN server running")

        while True:
            events = self.selector.select(timeout=1)

            for key, mask in events:
                handler = key.data

                if handler is self:
                    self._handle_server_event(key.fileobj)
                else:
                    handler.handle_event(mask)

            self._check_timeouts()

    # ---------------- SERVER EVENTS ----------------

    def _handle_server_event(self, fd):
        if fd is self.listener:
            self._accept_client()
        elif fd == self.tun.fd:
            self._handle_tun_read()

    # ---------------- ACCEPT ----------------

    def _accept_client(self):
        conn, addr = self.listener.accept()

        if len(self.handshake_sessions) >= MAX_HANDSHAKES:
            conn.close()
            return

        conn.setblocking(False)

        self.session_counter += 1
        session = Session(conn, role=Role.SERVER)
        session.server = self
        session.id = self.session_counter
        session.handshake_deadline = time.time() + HANDSHAKE_TIMEOUT

        self.sessions_by_socket[conn] = session
        self.handshake_sessions.add(session)

        self.selector.register(conn, selectors.EVENT_READ, session)

        print(f"[INFO] New connection {session.id} from {addr}")

    # ---------------- TUN ROUTING ----------------

    def _handle_tun_read(self):
        packet = self.tun.read()
        if not packet or len(packet) < 20:
            return

        version = packet[0] >> 4
        if version != 4:
            return

        dst_ip = ".".join(map(str, packet[16:20]))
        session = self.sessions_by_ip.get(dst_ip)

        if session and session.phase == Phase.DATA:
            session.send_encrypted(packet)

    def inject_to_tun(self, packet):
        self.tun.write(packet)

    # ---------------- REGISTRY ----------------

    def register_ip(self, session, ip):
        self.sessions_by_ip[ip] = session

    def unregister_session(self, session):
        sock = session.sock

        try:
            self.selector.unregister(sock)
        except:
            pass

        if session.assigned_ip:
            self.release_ip(session.assigned_ip)
            self.sessions_by_ip.pop(session.assigned_ip, None)

        self.sessions_by_socket.pop(sock, None)

    # ---------------- TIMEOUT ----------------

    def _check_timeouts(self):
        now = time.time()

        for session in list(self.sessions_by_socket.values()):
            if session.phase == Phase.HANDSHAKE:
                if now > session.handshake_deadline:
                    session.terminate("Handshake timeout")


if __name__ == "__main__":
    VPNServer().run()
