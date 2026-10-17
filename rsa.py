"""
Educational RSA implementation.

Author: Rishi Raj Jaiswal
Roll No: 86

RSA is used in this assignment for:
  1. encrypting the 32-bit Simplified IDEA secret key with the server public key
  2. creating the client's digital signature over the Whirlpool digest
  3. verifying the client's signature with the client's public key
"""

from __future__ import annotations

import math
import secrets
from dataclasses import dataclass

from config import RSA_BITS, RSA_E


@dataclass(frozen=True)
class RSAPublicKey:
    e: int
    n: int


@dataclass(frozen=True)
class RSAPrivateKey:
    d: int
    n: int


@dataclass(frozen=True)
class RSAKeyPair:
    public: RSAPublicKey
    private: RSAPrivateKey
    p: int
    q: int
    phi: int
    e: int


def gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return abs(a)


def extended_gcd(a: int, b: int):
    if b == 0:
        return a, 1, 0

    g, x1, y1 = extended_gcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


def mod_inverse(a: int, modulus: int) -> int:
    g, x, _ = extended_gcd(a, modulus)
    if g != 1:
        raise ValueError("Multiplicative inverse does not exist.")
    return x % modulus


def is_probable_prime(n: int, rounds: int = 20) -> bool:
    if n < 2:
        return False

    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    if n in small_primes:
        return True

    if any(n % p == 0 for p in small_primes):
        return False

    d = n - 1
    s = 0
    while d % 2 == 0:
        s += 1
        d //= 2

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)

        if x in (1, n - 1):
            continue

        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False

    return True


def generate_prime(bits: int) -> int:
    if bits < 128:
        raise ValueError("Use at least 128 bits for this implementation.")

    while True:
        candidate = secrets.randbits(bits)
        candidate |= (1 << (bits - 1))
        candidate |= 1

        if is_probable_prime(candidate):
            return candidate


def generate_keypair(bits: int = RSA_BITS, e: int = RSA_E) -> RSAKeyPair:
    """
    Generate RSA from key-generation parameters:
    prime size and public exponent.
    """
    if bits < 256:
        raise ValueError("RSA_BITS must be at least 256.")

    if e <= 1 or e % 2 == 0:
        raise ValueError("RSA public exponent must be odd and greater than 1.")

    while True:
        p = generate_prime(bits)
        q = generate_prime(bits)

        if p == q:
            continue

        phi = (p - 1) * (q - 1)

        if math.gcd(e, phi) != 1:
            continue

        n = p * q
        d = mod_inverse(e, phi)

        return RSAKeyPair(
            public=RSAPublicKey(e=e, n=n),
            private=RSAPrivateKey(d=d, n=n),
            p=p,
            q=q,
            phi=phi,
            e=e,
        )


def encrypt_int(message: int, public_key: RSAPublicKey) -> int:
    if not 0 <= message < public_key.n:
        raise ValueError("RSA plaintext integer must be smaller than n.")
    return pow(message, public_key.e, public_key.n)


def decrypt_int(ciphertext: int, private_key: RSAPrivateKey) -> int:
    if not 0 <= ciphertext < private_key.n:
        raise ValueError("RSA ciphertext integer must be smaller than n.")
    return pow(ciphertext, private_key.d, private_key.n)


def sign_digest(digest_hex: str, private_key: RSAPrivateKey) -> int:
    """Create a textbook RSA signature over a Whirlpool digest."""
    digest = int(digest_hex, 16)

    if digest >= private_key.n:
        raise ValueError(
            "RSA modulus is too small for the 512-bit Whirlpool digest. "
            "Increase RSA_BITS."
        )

    return pow(digest, private_key.d, private_key.n)


def verify_digest(
    digest_hex: str,
    signature: int,
    public_key: RSAPublicKey,
) -> bool:
    digest = int(digest_hex, 16)

    if digest >= public_key.n:
        return False

    recovered = pow(signature, public_key.e, public_key.n)
    return recovered == digest


def public_key_to_dict(key: RSAPublicKey) -> dict:
    return {"e": key.e, "n": key.n}


def public_key_from_dict(data: dict) -> RSAPublicKey:
    return RSAPublicKey(e=int(data["e"]), n=int(data["n"]))


if __name__ == "__main__":
    print("RSA self-test")

    pair = generate_keypair(bits=256)
    message = 123456789
    ciphertext = encrypt_int(message, pair.public)
    recovered = decrypt_int(ciphertext, pair.private)

    print(
        "Encryption/decryption:",
        "PASS" if recovered == message else "FAIL",
    )

    digest = (
        "4E2448A4C6F486BB16B6562C73B4020B"
        "F3043E3A731BCE721AE1B303D97E6D4C"
        "7181EEBDB6C57E277D0E34957114CBD6"
        "C797FC9D95D8B582D225292076D4EEF5"
    )

    pair = generate_keypair(bits=512)
    signature = sign_digest(digest, pair.private)

    print(
        "Signature verification:",
        "PASS" if verify_digest(digest, signature, pair.public) else "FAIL",
    )
