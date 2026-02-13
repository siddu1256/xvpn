import socket
import selectors
import sys
import ipaddress

from tun import TUNInterface
from session import Session, Role, Phase

SERVER_IP = "SERVER_IP"
SERVER_PORT = 5555

TUN_NAME = "tun0"
TUN_IP = "10.8.0.2/24" #TUN IP RANGE
MTU = 1400


class VPNClient:

    def __init__(self):
        self.selector = selectors.DefaultSelector()

        # Overlay network (must match server)
        self.overlay_network = ipaddress.ip_network("10.8.0.0/24")

        print("[*] Creating client TUN interface")
        self.tun = TUNInterface(TUN_NAME, TUN_IP, mtu=MTU)
        self.selector.register(self.tun.fd, selectors.EVENT_READ, self)

        print("[*] Connecting to server...")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setblocking(False)

        try:
            self.sock.connect((SERVER_IP, SERVER_PORT))
        except BlockingIOError:
            pass  # expected for non-blocking connect

        self.session = Session(self.sock, role=Role.CLIENT)
        self.session.server = self  # reuse interface contract
        self.session.id = 1

        self.selector.register(self.sock, selectors.EVENT_READ, self.session)

    # ---------------- EVENT LOOP ----------------

    def run(self):
        print("[*] Client event loop started")

        while True:
            events = self.selector.select(timeout=1)

            for key, mask in events:
                handler = key.data

                if handler is self:
                    self._handle_tun_read()
                else:
                    handler.handle_event(mask)

    # ---------------- TUN ROUTING ----------------

    def _handle_tun_read(self):
        packet = self.tun.read()
        if not packet or len(packet) < 20:
            return

        version = packet[0] >> 4
        if version != 4:
            return

        # Only send if handshake complete
        if self.session.phase == Phase.DATA:
            self.session.send_encrypted(packet)

    # ---------------- SERVER CALLBACKS ----------------

    # Session expects these methods to exist
    def inject_to_tun(self, packet):
        self.tun.write(packet)

    def unregister_session(self, session):
        print("[ERROR] Session terminated")
        try:
            self.selector.unregister(self.sock)
        except:
            pass
        self.sock.close()
        sys.exit(1)

    def allocate_ip(self):
        # Client does not allocate
        return None

    def register_ip(self, session, ip):
        # Client does not register overlay IP
        pass


if __name__ == "__main__":
    VPNClient().run()
