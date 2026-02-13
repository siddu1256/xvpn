import os
import fcntl
import struct
import subprocess

# Constants
TUNSETIFF = 0x400454ca
IFF_TUN   = 0x0001
IFF_NO_PI = 0x1000

class TUNInterface:
    def __init__(self, name="tun0", ip=None, mtu=1400, nonblocking=True):
        self.name = name

        # 1. Open TUN device
        self.fd = os.open("/dev/net/tun", os.O_RDWR)

        # 2. Create TUN interface
        ifr = struct.pack(
            "16sH",
            name.encode(),
            IFF_TUN | IFF_NO_PI
        )
        fcntl.ioctl(self.fd, TUNSETIFF, ifr)

        print(f"[+] {self.name} created")

        # 3. Set non-blocking mode if requested
        if nonblocking:
            flags = fcntl.fcntl(self.fd, fcntl.F_GETFL)
            fcntl.fcntl(self.fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
            print(f"[+] {self.name} set to non-blocking mode")

        # 4. Configure interface if IP is provided
        if ip:
            self._configure(ip, mtu)

    def _run(self, cmd):
        subprocess.run(cmd, check=True)

    def _configure(self, ip, mtu):
        print(f"[+] configuring {self.name}")

        self._run(["ip", "link", "set", self.name, "up"])
        self._run(["ip", "link", "set", self.name, "mtu", str(mtu)])
        self._run(["ip", "addr", "add", ip, "dev", self.name])

        print(f"[+] {self.name} up with IP {ip}, MTU {mtu}")

    def read(self, size=2048):
        try:
            packet = os.read(self.fd, size)
        except BlockingIOError:
            return None

        print("received packet len:", len(packet))
        print("packet info:", self.packet_info(packet))
        return packet

    def write(self, data):
        os.write(self.fd, data)

    def packet_info(self, packet):
        if len(packet) < 20:
            return "packet too short"

        version = packet[0] >> 4
        if version == 4:
            src = ".".join(map(str, packet[12:16]))
            dst = ".".join(map(str, packet[16:20]))
            proto = packet[9]
            return f"IPv4 {src} -> {dst} proto={proto}"

        return "unknown packet"
