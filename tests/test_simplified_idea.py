"""
Tests for Simplified IDEA.

Author: Rishi Raj Jaiswal
Roll No: 86
"""

from simplified_idea import (
    decrypt_block,
    decrypt_bytes,
    encrypt_block,
    encrypt_bytes,
    generate_decryption_subkeys,
    generate_encryption_subkeys,
)


def test_published_vector():
    plaintext = int("1001110010101100", 2)
    key = int(
        "11011100011011110011111101011001",
        2,
    )
    expected_ciphertext = int(
        "1011101101001011",
        2,
    )

    ciphertext = encrypt_block(
        plaintext,
        key,
    )

    assert ciphertext == expected_ciphertext
    assert decrypt_block(
        ciphertext,
        key,
    ) == plaintext


def test_key_schedule():
    key = int(
        "11011100011011110011111101011001",
        2,
    )

    keys = generate_encryption_subkeys(key)

    assert len(keys) == 28
    assert keys[:6] == [
        0xD, 0xC, 0x6, 0xF, 0x3, 0xF
    ]

    decryption_keys = (
        generate_decryption_subkeys(keys)
    )

    assert len(decryption_keys) == 28


def test_message_round_trip():
    key = int("DC6F3F59", 16)
    message = "Hello Server"

    ciphertext = encrypt_bytes(
        message.encode(),
        key,
    )

    plaintext = decrypt_bytes(
        ciphertext,
        key,
    )

    assert plaintext.decode() == message
