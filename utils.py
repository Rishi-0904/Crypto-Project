"""
Shared client/server utilities.

Author: Rishi Raj Jaiswal
Roll No: 86
"""

from __future__ import annotations

import json
import socket
from typing import Any

from config import ROLL_NO, STUDENT_NAME


def send_json(sock: socket.socket, data: dict[str, Any]) -> None:
    payload = (
        json.dumps(data, separators=(",", ":")) + "\n"
    ).encode("utf-8")
    sock.sendall(payload)


def receive_json(sock: socket.socket) -> dict[str, Any]:
    chunks = bytearray()

    while True:
        chunk = sock.recv(4096)

        if not chunk:
            raise ConnectionError(
                "Connection closed before a complete message arrived."
            )

        chunks.extend(chunk)

        if b"\n" in chunk:
            break

    line = bytes(chunks).split(b"\n", 1)[0]
    return json.loads(line.decode("utf-8"))


def header(title: str) -> None:
    print()
    print("=" * 72)
    print(title)
    print(f"Name   : {STUDENT_NAME}")
    print(f"Roll No: {ROLL_NO}")
    print("=" * 72)


def print_idea_traces(
    traces: list[dict],
    decryption: bool = False,
) -> None:
    label = "DECRYPTION" if decryption else "ENCRYPTION"

    print()
    print(f"--- SIMPLIFIED IDEA {label} INTERMEDIATE PROCESS ---")

    for block in traces:
        print(f"\nBlock {block['block_index']}:")

        if decryption:
            print(f"  Cipher block : {block['ciphertext']:016b}")
        else:
            print(f"  Plain block  : {block['plaintext']:016b}")

        for round_data in block["rounds"]:
            print(f"  Round {round_data['round']}")
            print(
                "    Input : "
                + " ".join(
                    f"{x:04b}"
                    for x in round_data["input"]
                )
            )
            print(
                "    Keys  : "
                + " ".join(
                    f"{x:04b}"
                    for x in round_data["keys"]
                )
            )

            max_step = 14 if round_data["round"] < 5 else 4

            for step in range(1, max_step + 1):
                if f"step_{step}" in round_data:
                    print(
                        f"    Step {step:02d}: "
                        f"{round_data[f'step_{step}']:04b}"
                    )

            print(
                "    Output: "
                + " ".join(
                    f"{x:04b}"
                    for x in round_data["output"]
                )
            )

        if decryption:
            print(f"  Plain block  : {block['plaintext']:016b}")
        else:
            print(f"  Cipher block : {block['ciphertext']:016b}")
