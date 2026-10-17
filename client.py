"""
Secure message-exchange client for Assignment 1.

Author: Rishi Raj Jaiswal
Roll No: 86

Client:
  - Simplified IDEA encrypts the message.
  - RSA encrypts the secret key.
  - Whirlpool hashes the message.
  - RSA signs the Whirlpool digest.
"""

from __future__ import annotations

import argparse
import socket

from config import (
    DEFAULT_SECRET_KEY_HEX,
    HOST,
    PORT,
    RSA_BITS,
    RSA_E,
)
from rsa import (
    encrypt_int,
    generate_keypair,
    public_key_from_dict,
    public_key_to_dict,
    sign_digest,
)
from simplified_idea import (
    encrypt_bytes,
    key_from_hex,
)
from utils import (
    header,
    print_idea_traces,
    receive_json,
    send_json,
)
from whirlpool import whirlpool


def parse_args():
    parser = argparse.ArgumentParser(
        description="Assignment 1 secure client"
    )
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--bits", type=int, default=RSA_BITS)
    parser.add_argument("--e", type=int, default=RSA_E)
    parser.add_argument("--message", default=None)
    parser.add_argument("--secret-key", default=None)
    return parser.parse_args()


def main():
    args = parse_args()
    header("ASSIGNMENT 1 - CLIENT")

    print("Symmetric Algorithm : Simplified IDEA")
    print("Asymmetric Algorithm: RSA")
    print("Hash Algorithm      : Whirlpool")

    message = args.message
    if message is None:
        message = input("\nInput Message: ")

    secret_key_hex = args.secret_key

    if secret_key_hex is None:
        secret_key_hex = input(
            f"Secret Key (8 hex digits) [{DEFAULT_SECRET_KEY_HEX}]: "
        ).strip()

        if not secret_key_hex:
            secret_key_hex = DEFAULT_SECRET_KEY_HEX

    secret_key = key_from_hex(secret_key_hex)
    message_bytes = message.encode("utf-8")

    print("\n--- CLIENT INPUT ---")
    print(f"Message: {message}")
    print(f"Secret Key: {secret_key:08X}")

    print("\n--- CLIENT RSA KEY-GENERATION PARAMETERS ---")
    print(f"Prime size (bits): {args.bits}")
    print(f"Public exponent e: {args.e}")

    print("\nGenerating client RSA keys...")
    client_keys = generate_keypair(args.bits, args.e)

    print("\n--- CLIENT RSA KEYS ---")
    print(f"p = {client_keys.p}")
    print(f"q = {client_keys.q}")
    print(f"phi(n) = {client_keys.phi}")
    print(
        "Public Key (e,n) = "
        f"({client_keys.public.e}, {client_keys.public.n})"
    )
    print(
        "Private Key (d,n) = "
        f"({client_keys.private.d}, {client_keys.private.n})"
    )

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        print(
            f"\nConnecting to server "
            f"{args.host}:{args.port}..."
        )
        sock.connect((args.host, args.port))

        # Step 1: request the server public key.
        send_json(sock, {"type": "PUBLIC_KEY_REQUEST"})
        response = receive_json(sock)

        if response.get("type") != "SERVER_PUBLIC_KEY":
            raise RuntimeError(
                response.get(
                    "message",
                    "Server did not return a public key.",
                )
            )

        server_public_key = public_key_from_dict(
            response["public_key"]
        )

        print("\n--- SERVER PUBLIC KEY RECEIVED ---")
        print(
            "Public Key (e,n): "
            f"({server_public_key.e}, {server_public_key.n})"
        )

        # Step 2: Simplified IDEA encrypts the message.
        ciphertext, traces = encrypt_bytes(
            message_bytes,
            secret_key,
            True,
        )

        print_idea_traces(traces, decryption=False)
        print(
            f"\nCipher text: "
            f"{ciphertext.hex().upper()}"
        )

        # Step 3: RSA encrypts the symmetric secret key.
        encrypted_secret_key = encrypt_int(
            secret_key,
            server_public_key,
        )

        print("\n--- ENCRYPTED SECRET KEY ---")
        print(
            f"Encrypted Secret Key: "
            f"{encrypted_secret_key}"
        )

        # Step 4: Whirlpool hashes the original message.
        digest = whirlpool(message_bytes)

        print("\n--- WHIRLPOOL HASH ---")
        print(f"Hash code: {digest}")

        # Step 5: RSA signs the Whirlpool digest.
        signature = sign_digest(
            digest,
            client_keys.private,
        )

        print("\n--- DIGITAL SIGNATURE ---")
        print(f"Digital Signature: {signature}")

        packet = {
            "type": "SECURE_MESSAGE",
            "ciphertext": ciphertext.hex().upper(),
            "encrypted_secret_key": str(
                encrypted_secret_key
            ),
            "signature": str(signature),
            "client_public_key": public_key_to_dict(
                client_keys.public
            ),
        }

        print("\n--- DATA SENT TO SERVER ---")
        print(
            "Ciphertext + Encrypted Secret Key + "
            "Client Signature + Client Public Key"
        )

        send_json(sock, packet)

        result = receive_json(sock)

        if result.get("type") == "VERIFICATION_RESULT":
            print("\n--- SERVER VERIFICATION RESULT ---")
            print(
                f"Verification code: "
                f"{result['verification_code']}"
            )
            print(
                "Signature: "
                f"{'VALID' if result['valid'] else 'INVALID'}"
            )
            print(
                f"Message: {result['message']}"
            )
        else:
            print(
                f"\nServer error: "
                f"{result.get('message', result)}"
            )


if __name__ == "__main__":
    main()
