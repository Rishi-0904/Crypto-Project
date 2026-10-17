"""
Dependency-free test runner.

Author: Rishi Raj Jaiswal
Roll No: 86
"""

import os
import sys

sys.path.insert(
    0,
    os.path.dirname(
        os.path.dirname(__file__)
    ),
)

from test_simplified_idea import (
    test_key_schedule,
    test_message_round_trip,
    test_published_vector,
)
from test_rsa import (
    test_rsa_encrypt_decrypt,
    test_rsa_signature,
)
from test_whirlpool import (
    test_a,
    test_abc,
    test_empty,
)


TESTS = [
    test_published_vector,
    test_key_schedule,
    test_message_round_trip,
    test_rsa_encrypt_decrypt,
    test_rsa_signature,
    test_empty,
    test_a,
    test_abc,
]


if __name__ == "__main__":
    for test in TESTS:
        test()
        print("PASS:", test.__name__)

    print("ALL TESTS PASSED")
