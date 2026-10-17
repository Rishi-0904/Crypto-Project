"""
Secure message-exchange server for Assignment 1.

Author: Rishi Raj Jaiswal
Roll No: 86

Server:
  - RSA decrypts the encrypted Simplified IDEA key.
  - Simplified IDEA decrypts the message.
  - Whirlpool hashes the recovered message.
  - RSA verifies the client signature.
"""

from __future__ import annotations

import argparse
import socket

from config import HOST, PORT, RSA_BITS, RSA_E
from rsa import (
    decrypt_int,
    generate_keypair,
    public_key_from_dict,
    verify_digest,
)
from simplified_idea import decrypt_bytes
from utils import (
    header,
    print_idea_traces,
    receive_json,
    send_json,
)
from whirlpool import whirlpool


def parse_args():
    parser = argparse.ArgumentParser(
        description="Assignment 1 secure server"
    )
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--bits", type=int, default=RSA_BITS)
    parser.add_argument("--e", type=int, default=RSA_E)
    return parser.parse_args()


def process_client(
    conn: socket.socket,
    server_keys,
) -> None:
    request = receive_json(conn)

    if request.get("type") != "PUBLIC_KEY_REQUEST":
        raise ValueError(
            "Expected PUBLIC_KEY_REQUEST from client."
        )

    # Send only the server public key.
    send_json(
        conn,
        {
            "type": "SERVER_PUBLIC_KEY",
            "public_key": {
                "e": server_keys.public.e,
                "n": server_keys.public.n,
            },
        },
    )

    packet = receive_json(conn)

    if packet.get("type") != "SECURE_MESSAGE":
        raise ValueError(
            "Expected SECURE_MESSAGE from client."
        )

    ciphertext = bytes.fromhex(
        packet["ciphertext"]
    )
    encrypted_secret_key = int(
        packet["encrypted_secret_key"]
    )
    signature = int(packet["signature"])

    client_public_key = public_key_from_dict(
        packet["client_public_key"]
    )

    print("\n--- RECEIVED FROM CLIENT ---")
    print(
        f"Ciphertext          : "
        f"{packet['ciphertext']}"
    )
    print(
        f"Encrypted Secret Key: "
        f"{encrypted_secret_key}"
    )
    print(
        f"Client Public Key e : "
        f"{client_public_key.e}"
    )
    print(
        f"Client Public Key n : "
        f"{client_public_key.n}"
    )
    print(f"Client Signature    : {signature}")

    # RSA decrypts the symmetric key.
    secret_key = decrypt_int(
        encrypted_secret_key,
        server_keys.private,
    )

    print("\n--- RSA SECRET-KEY DECRYPTION ---")
    print(
        f"Decrypted Secret Key: "
        f"{secret_key:08X}"
    )

    # Simplified IDEA decrypts the ciphertext.
    plaintext, traces = decrypt_bytes(
        ciphertext,
        secret_key,
        True,
    )

    print_idea_traces(
        traces,
        decryption=True,
    )

    message = plaintext.decode("utf-8")

    print(
        f"\nDecrypt Message: {message}"
    )

    # Whirlpool hash of the recovered message.
    digest = whirlpool(plaintext)

    print("\n--- WHIRLPOOL HASH ---")
    print(f"Hash code: {digest}")

    # Verify the client's signature.
    valid = verify_digest(
        digest,
        signature,
        client_public_key,
    )

    verification_code = pow(
        signature,
        client_public_key.e,
        client_public_key.n,
    )

    print("\n--- SIGNATURE VERIFICATION ---")
    print(
        f"Verification code: "
        f"{verification_code}"
    )
    print(
        f"Signature: "
        f"{'VALID' if valid else 'INVALID'}"
    )
    print(
        f"Message: "
        f"{'ACCEPTED' if valid else 'REJECTED'}"
    )

    send_json(
        conn,
        {
            "type": "VERIFICATION_RESULT",
            "valid": valid,
            "verification_code": str(
                verification_code
            ),
            "hash": digest,
            "message": (
                "ACCEPTED"
                if valid
                else "REJECTED"
            ),
        },
    )


def main():
    args = parse_args()
    header("ASSIGNMENT 1 - SERVER")

    print("Symmetric Algorithm : Simplified IDEA")
    print("Asymmetric Algorithm: RSA")
    print("Hash Algorithm      : Whirlpool")

    print(
        "\n--- SERVER RSA "
        "KEY-GENERATION PARAMETERS ---"
    )
    print(
        f"Prime size (bits): {args.bits}"
    )
    print(
        f"Public exponent e: {args.e}"
    )

    print("\nGenerating server RSA keys...")
    server_keys = generate_keypair(
        args.bits,
        args.e,
    )

    print("\n--- SERVER RSA KEYS ---")
    print(f"p = {server_keys.p}")
    print(f"q = {server_keys.q}")
    print(f"phi(n) = {server_keys.phi}")
    print(
        "Public Key (e,n) = "
        f"({server_keys.public.e}, "
        f"{server_keys.public.n})"
    )
    print(
        "Private Key (d,n) = "
        f"({server_keys.private.d}, "
        f"{server_keys.private.n})"
    )

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    ) as server:
        server.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_REUSEADDR,
            1,
        )
        server.bind((args.host, args.port))
        server.listen(5)

        print(
            f"\nServer listening on "
            f"{args.host}:{args.port}"
        )
        print("Waiting for client...")

        try:
            while True:
                conn, address = server.accept()

                print(
                    f"\nClient connected from "
                    f"{address}"
                )

                with conn:
                    try:
                        process_client(
                            conn,
                            server_keys,
                        )
                    except Exception as exc:
                        print(
                            f"\nERROR: {exc}"
                        )

                        try:
                            send_json(
                                conn,
                                {
                                    "type": "ERROR",
                                    "message": str(exc),
                                },
                            )
                        except Exception:
                            pass

                print(
                    "\nClient connection closed. "
                    "Waiting for another client..."
                )

        except KeyboardInterrupt:
            print("\nServer stopped.")


if __name__ == "__main__":
    main()
