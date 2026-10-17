"""
Tests for the from-scratch Whirlpool implementation.

Author: Rishi Raj Jaiswal
Roll No: 86
"""

from whirlpool import whirlpool


def test_empty():
    assert whirlpool(b"") == (
        "19FA61D75522A4669B44E39C1D2E1726"
        "C530232130D407F89AFEE0964997F7A7"
        "3E83BE698B288FEBCF88E3E03C4F0757"
        "EA8964E59B63D93708B138CC42A66EB3"
    )


def test_a():
    assert whirlpool(b"a") == (
        "8ACA2602792AEC6F11A67206531FB7D7"
        "F0DFF59413145E6973C45001D0087B42"
        "D11BC645413AEFF63A42391A39145A59"
        "1A92200D560195E53B478584FDAE231A"
    )


def test_abc():
    assert whirlpool(b"abc") == (
        "4E2448A4C6F486BB16B6562C73B4020B"
        "F3043E3A731BCE721AE1B303D97E6D4C"
        "7181EEBDB6C57E277D0E34957114CBD6"
        "C797FC9D95D8B582D225292076D4EEF5"
    )
