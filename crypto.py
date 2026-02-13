from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hmac
import os


# =============================
# X25519
# =============================

def generate_keypair():
    private_key = x25519.X25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key


def serialize_public_key(pubkey):
    return pubkey.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
def compute_finished(master_secret: bytes, transcript: bytes) -> bytes:
    h = hmac.HMAC(master_secret, hashes.SHA256())
    h.update(transcript)
    return h.finalize()

def load_public_key(data: bytes):
    return x25519.X25519PublicKey.from_public_bytes(data)


def derive_shared_secret(private_key, peer_public_key):
    return private_key.exchange(peer_public_key)


# =============================
# HKDF
# =============================

def hkdf_extract_expand(shared_secret: bytes,
                        salt: bytes,
                        info: bytes,
                        length: int = 32) -> bytes:

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
        backend=default_backend()
    )

    return hkdf.derive(shared_secret)


def derive_session_keys(shared_secret: bytes,
                        client_random: bytes,
                        server_random: bytes):

    salt = client_random + server_random

    master_secret = hkdf_extract_expand(
        shared_secret,
        salt=salt,
        info=b"VTLS-0 master",
        length=32
    )

    client_to_server_key = hkdf_extract_expand(
        master_secret,
        salt=None,
        info=b"VTLS-0 c2s key",
        length=32
    )

    server_to_client_key = hkdf_extract_expand(
        master_secret,
        salt=None,
        info=b"VTLS-0 s2c key",
        length=32
    )

    return master_secret, client_to_server_key, server_to_client_key


# =============================
# AES-GCM
# =============================

def build_nonce(prefix: bytes, counter: int) -> bytes:
    """
    prefix: 4 bytes
    counter: 64-bit integer
    """
    return prefix + counter.to_bytes(8, "big")


def encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = None):
    aesgcm = AESGCM(key)
    return aesgcm.encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = None):
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, aad)
# =============================
# Ed25519 Identity
# =============================

def load_static_private(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_static_public(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def sign_data(private_key, data: bytes) -> bytes:
    return private_key.sign(data)


def verify_signature(public_key, signature: bytes, data: bytes):
    public_key.verify(signature, data)