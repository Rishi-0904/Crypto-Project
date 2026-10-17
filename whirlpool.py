"""
Whirlpool v3 hash implementation from scratch.

Author: Rishi Raj Jaiswal
Roll No: 86

No hashlib or third-party Whirlpool implementation is used.

Whirlpool:
  - 512-bit digest
  - 512-bit message blocks
  - 10 rounds
  - 8 x 64-bit internal words
  - GF(2^8) arithmetic with polynomial 0x11D
  - Miyaguchi-Preneel compression
"""

from __future__ import annotations

MASK64 = (1 << 64) - 1
BLOCK_SIZE = 64
ROUNDS = 10

# Final Whirlpool v3 S-box.
SBOX = bytes.fromhex("""
18 23 C6 E8 87 B8 01 4F 36 A6 D2 F5 79 6F 91 52
60 BC 9B 8E A3 0C 7B 35 1D E0 D7 C2 2E 4B FE 57
15 77 37 E5 9F F0 4A DA 58 C9 29 0A B1 A0 6B 85
BD 5D 10 F4 CB 3E 05 67 E4 27 41 8B A7 7D 95 D8
FB EE 7C 66 DD 17 47 9E CA 2D BF 07 AD 5A 83 33
63 02 AA 71 C8 19 49 D9 F2 E3 5B 88 9A 26 32 B0
E9 0F D5 80 BE CD 34 48 FF 7A 90 5F 20 68 1A AE
B4 54 93 22 64 F1 73 12 40 08 C3 EC DB A1 8D 3D
97 00 CF 2B 76 82 D6 1B B5 AF 6A 50 45 F3 30 EF
3F 55 A2 EA 65 BA 2F C0 DE 1C FD 4D 92 75 06 8A
B2 E6 0E 1F 62 D4 A8 96 F9 C5 25 59 84 72 39 4C
5E 78 38 8C D1 A5 E2 61 B3 21 9C 1E 43 C7 FC 04
51 99 6D 0D FA DF 7E 24 3B AB CE 11 8F 4E B7 EB
3C 81 94 F7 B9 13 2C D3 E7 6E C4 03 56 44 7F A9
2A BB C1 53 DC 0B 9D 6C 31 74 F6 46 AC 89 14 E1
16 3A 69 09 70 B6 D0 ED CC 42 98 A4 28 5C F8 86
""")

if len(SBOX) != 256:
    raise RuntimeError("Whirlpool S-box must contain 256 bytes.")


def _gf_mul2(value: int) -> int:
    value <<= 1
    if value & 0x100:
        value ^= 0x11D
    return value & 0xFF


def _rotate_right_64(value: int, bits: int) -> int:
    return ((value >> bits) | (value << (64 - bits))) & MASK64


def _build_tables() -> tuple[list[list[int]], list[int]]:
    """
    Derive the eight 64-bit Whirlpool tables and ten round constants
    directly from the S-box.
    """
    t0: list[int] = []

    for s1 in SBOX:
        s2 = _gf_mul2(s1)
        s4 = _gf_mul2(s2)
        s5 = s4 ^ s1
        s8 = _gf_mul2(s4)
        s9 = s8 ^ s1

        word = (
            (s1 << 56)
            | (s1 << 48)
            | (s4 << 40)
            | (s1 << 32)
            | (s8 << 24)
            | (s5 << 16)
            | (s2 << 8)
            | s9
        )
        t0.append(word)

    tables = [t0]
    for i in range(1, 8):
        tables.append(
            [_rotate_right_64(value, 8 * i) for value in t0]
        )

    round_constants: list[int] = []

    for r in range(ROUNDS):
        i = 8 * r
        rc = (
            (tables[0][i] & 0xFF00000000000000)
            ^ (tables[1][i + 1] & 0x00FF000000000000)
            ^ (tables[2][i + 2] & 0x0000FF0000000000)
            ^ (tables[3][i + 3] & 0x000000FF00000000)
            ^ (tables[4][i + 4] & 0x00000000FF000000)
            ^ (tables[5][i + 5] & 0x0000000000FF0000)
            ^ (tables[6][i + 6] & 0x000000000000FF00)
            ^ (tables[7][i + 7] & 0x00000000000000FF)
        )
        round_constants.append(rc)

    return tables, round_constants


TABLES, ROUND_CONSTANTS = _build_tables()


def _round_key(key: list[int], round_number: int) -> list[int]:
    result = []

    for i in range(8):
        value = (
            TABLES[0][(key[i] >> 56) & 0xFF]
            ^ TABLES[1][(key[(i - 1) % 8] >> 48) & 0xFF]
            ^ TABLES[2][(key[(i - 2) % 8] >> 40) & 0xFF]
            ^ TABLES[3][(key[(i - 3) % 8] >> 32) & 0xFF]
            ^ TABLES[4][(key[(i - 4) % 8] >> 24) & 0xFF]
            ^ TABLES[5][(key[(i - 5) % 8] >> 16) & 0xFF]
            ^ TABLES[6][(key[(i - 6) % 8] >> 8) & 0xFF]
            ^ TABLES[7][key[(i - 7) % 8] & 0xFF]
        )

        if i == 0:
            value ^= ROUND_CONSTANTS[round_number]

        result.append(value & MASK64)

    return result


def _cipher_round(state: list[int], round_key: list[int]) -> list[int]:
    result = []

    for i in range(8):
        value = (
            TABLES[0][(state[i] >> 56) & 0xFF]
            ^ TABLES[1][(state[(i - 1) % 8] >> 48) & 0xFF]
            ^ TABLES[2][(state[(i - 2) % 8] >> 40) & 0xFF]
            ^ TABLES[3][(state[(i - 3) % 8] >> 32) & 0xFF]
            ^ TABLES[4][(state[(i - 4) % 8] >> 24) & 0xFF]
            ^ TABLES[5][(state[(i - 5) % 8] >> 16) & 0xFF]
            ^ TABLES[6][(state[(i - 6) % 8] >> 8) & 0xFF]
            ^ TABLES[7][state[(i - 7) % 8] & 0xFF]
            ^ round_key[i]
        )
        result.append(value & MASK64)

    return result


def _compress(hash_state: list[int], block: bytes) -> list[int]:
    message_words = [
        int.from_bytes(block[i:i + 8], "big")
        for i in range(0, BLOCK_SIZE, 8)
    ]

    key = hash_state[:]
    state = [
        message_words[i] ^ key[i]
        for i in range(8)
    ]

    for round_number in range(ROUNDS):
        key = _round_key(key, round_number)
        state = _cipher_round(state, key)

    return [
        (hash_state[i] ^ state[i] ^ message_words[i]) & MASK64
        for i in range(8)
    ]


def whirlpool(data: bytes | bytearray | str) -> str:
    """
    Return the Whirlpool v3 digest as an uppercase hexadecimal string.

    Strings are encoded as UTF-8.
    """
    if isinstance(data, str):
        data = data.encode("utf-8")
    else:
        data = bytes(data)

    bit_length = len(data) * 8

    # Append a 1-bit, zero padding, and the 256-bit big-endian length.
    padded = bytearray(data)
    padded.append(0x80)

    while (len(padded) + 32) % BLOCK_SIZE != 0:
        padded.append(0)

    padded.extend(bit_length.to_bytes(32, "big"))

    hash_state = [0] * 8

    for offset in range(0, len(padded), BLOCK_SIZE):
        hash_state = _compress(
            hash_state,
            bytes(padded[offset:offset + BLOCK_SIZE]),
        )

    return "".join(f"{word:016X}" for word in hash_state)


def self_test() -> None:
    expected_empty = (
        "19FA61D75522A4669B44E39C1D2E1726"
        "C530232130D407F89AFEE0964997F7A7"
        "3E83BE698B288FEBCF88E3E03C4F0757"
        "EA8964E59B63D93708B138CC42A66EB3"
    )

    expected_a = (
        "8ACA2602792AEC6F11A67206531FB7D7"
        "F0DFF59413145E6973C45001D0087B42"
        "D11BC645413AEFF63A42391A39145A59"
        "1A92200D560195E53B478584FDAE231A"
    )

    expected_abc = (
        "4E2448A4C6F486BB16B6562C73B4020B"
        "F3043E3A731BCE721AE1B303D97E6D4C"
        "7181EEBDB6C57E277D0E34957114CBD6"
        "C797FC9D95D8B582D225292076D4EEF5"
    )

    assert whirlpool(b"") == expected_empty
    assert whirlpool(b"a") == expected_a
    assert whirlpool(b"abc") == expected_abc


if __name__ == "__main__":
    self_test()
    print("Whirlpool self-test: PASS")
    print("Whirlpool('abc'):")
    print(whirlpool("abc"))
