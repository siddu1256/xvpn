# xvpn-core

A custom-built, multi-client, authenticated Layer-3 VPN concentrator implemented entirely in userspace using Linux TUN interfaces and modern cryptography.

---

## Overview

**xvpn-core** is a secure overlay VPN protocol and concentrator architecture built from first principles without relying on TLS libraries or existing VPN frameworks.

It implements:

* Linux TUN-based Layer 3 packet forwarding
* X25519 ephemeral key exchange (forward secrecy)
* Ed25519 server authentication
* HKDF-SHA256 key derivation
* AES-256-GCM authenticated encryption
* Deterministic nonce construction
* Per-session cryptographic isolation
* Event-driven, non-blocking I/O architecture
* Multi-client VPN concentrator model

The project focuses on protocol clarity, strict security boundaries, and clean architectural separation.

---

## Architecture

The system is structured into clearly separated layers:

```
tun.py        → Kernel interface (TUN device abstraction)
transport.py  → TCP framing layer (length-prefixed records)
crypto.py     → ECDH, HKDF, AES-GCM, Ed25519 logic
session.py    → Protocol state machine & per-session state
client.py     → Client bootstrap & event loop
server.py     → Multi-client VPN concentrator
```

The server acts as a secure overlay router for subnet `10.8.0.0/24`.

Each client:

* Establishes an authenticated handshake
* Receives a dynamically allocated overlay IP
* Maintains independent cryptographic state
* Is isolated from other sessions

---

## System Model

```
Client TUN
    ↓
Client Session (crypto + framing)
    ↓
TCP Transport
    ↓
Server Session (crypto + validation)
    ↓
Router Core (IP registry)
    ↓
Server TUN
```

Each session has:

* Independent key material
* Independent nonce counters
* Strict lifecycle control
* Overlay IP binding

---

## Cryptographic Design

### Handshake

* Ephemeral X25519 ECDH
* Ed25519 server identity signature
* Transcript binding
* HKDF-SHA256 key derivation
* Strict state machine enforcement

### Data Channel

* AES-256-GCM
* Directional keys:

  * client → server
  * server → client
* Deterministic nonce format:

  * 4-byte role prefix
  * 8-byte monotonic counter
* Strict replay protection
* Counter overflow termination

### Security Properties

* Forward secrecy
* Server authentication (pinned identity model)
* Transcript integrity binding
* Per-session key isolation
* Strict IP spoof prevention
* Fail-closed error handling
* Immediate termination on protocol violation

---

## Multi-Client VPN Concentrator

The server operates as a secure overlay concentrator:

* Concurrent TCP sessions
* Selector-based non-blocking event loop
* Managed overlay IP pool (`10.8.0.2–254`)
* Session registry:

  * socket → session
  * overlay IP → session
* Strict routing enforcement
* Automatic IP release on disconnect

Overlay subnet:

```
10.8.0.0/24
Server: 10.8.0.1
Clients: dynamically assigned
```

IP allocation occurs only after successful authentication.

Clients are prevented from impersonating other overlay identities.

---

## Networking Model

### Underlay

* TCP transport
* Length-prefixed framing
* Non-blocking sockets
* Selector-driven event loop

### Overlay

* Linux TUN interface
* IPv4 routing
* Per-client identity binding
* Encrypted Layer-3 packet transport

---

## Routing & Validation

### TUN → Client

* Validates IPv4 header
* Extracts destination IP
* Routes using `sessions_by_ip`
* Drops unknown destinations

### Client → TUN

After decryption:

* Validates packet length
* Verifies source IP equals assigned overlay IP
* Ensures destination is inside overlay subnet
* Terminates session on spoof attempt

Strict overlay identity binding is enforced.

---

## Failure Model

Session terminates immediately on:

* Decryption failure
* Protocol violation
* Counter overflow
* Invalid record type
* IP spoof attempt
* Overlay boundary violation
* Handshake timeout

Fail-fast, fail-closed behavior is enforced.

---

## Event-Driven Design

Both client and server are:

* Fully non-blocking
* Selector-driven
* Incremental frame processors
* Deterministic state machines
* Thread-free
* Async-free

No blocking `recv()` or `send()` calls are used.

---

## Current Feature Set

✔ Multi-client encrypted overlay
✔ Event-driven architecture
✔ Per-session crypto isolation
✔ Deterministic nonce strategy
✔ Replay protection
✔ Overlay IP pool allocator
✔ Strict routing validation
✔ Handshake timeout enforcement
✔ Controlled session lifecycle

---

## Not Yet Implemented

* NAT gateway mode
* Internet forwarding
* Rekeying
* UDP transport
* Version negotiation
* Traffic padding
* Access control policies
* Persistence across restarts
* Advanced DoS filtering
* Formal verification

---

## Requirements

* Linux with TUN support
* Python 3.10+
* `cryptography` library

Install dependencies:

```bash
pip install cryptography
```

---

## Running

### Start Server

```bash
sudo python3 server.py
```

### Start Client

```bash
sudo python3 client.py
```

Root privileges are required for TUN device access.

---

## Educational Focus

This project was built to deeply understand:

* Kernel ↔ userspace networking
* Overlay routing
* Authenticated key exchange
* Secure channel protocol design
* Event-driven network programming
* VPN concentrator architecture

It is intended as an educational systems project and is not production-hardened software.
