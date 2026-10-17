"""
Tests for RSA.

Author: Rishi Raj Jaiswal
Roll No: 86
"""

from rsa import (
    decrypt_int,
    encrypt_int,
    generate_keypair,
    sign_digest,
    verify_digest,
)


def test_rsa_encrypt_decrypt():
    pair = generate_keypair(bits=256)

    message = 123456789
    ciphertext = encrypt_int(
        message,
        pair.public,
    )

    assert decrypt_int(
        ciphertext,
        pair.private,
    ) == message


def test_rsa_signature():
    pair = generate_keypair(bits=512)

    digest = (
        "4E2448A4C6F486BB16B6562C73B4020B"
        "F3043E3A731BCE721AE1B303D97E6D4C"
        "7181EEBDB6C57E277D0E34957114CBD6"
        "C797FC9D95D8B582D225292076D4EEF5"
    )

    signature = sign_digest(
        digest,
        pair.private,
    )

    assert verify_digest(
        digest,
        signature,
        pair.public,
    )

    modified = (
        digest[:-1]
        + ("0" if digest[-1] != "0" else "1")
    )

    assert not verify_digest(
        modified,
        signature,
        pair.public,
    )
