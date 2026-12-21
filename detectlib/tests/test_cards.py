"""Tests for detectlib.cards: Luhn, card-scheme IIN table, published test PANs.

These are shared building blocks, so they are tested once here, not in every rule.
"""

from __future__ import annotations

import random

import pytest

import detectlib.cards as d
from detectlib.testing import MASTERCARD, VISA, luhn_complete, synthetic_pan


class TestLuhn:
    @pytest.mark.parametrize("pan", sorted(d.TEST_PANS))
    def test_published_test_pans_are_valid(self, pan):
        assert d.luhn_valid(pan)

    @pytest.mark.parametrize("number", ["9876543298765432", "4111111111111112", "5500005555555550"])
    def test_invalid_numbers_are_rejected(self, number):
        assert not d.luhn_valid(number)

    def test_any_single_digit_change_breaks_the_check(self):
        rng = random.Random(1)
        for i in range(200):
            pan = synthetic_pan(i)
            pos = rng.randrange(len(pan))
            other = rng.choice([c for c in "0123456789" if c != pan[pos]])
            assert not d.luhn_valid(pan[:pos] + other + pan[pos + 1 :])


class TestCardBrand:
    @pytest.mark.parametrize(
        ("pan", "brand"),
        [
            (VISA, "visa"),
            (MASTERCARD, "mastercard"),
            ("2223003122003222", "mastercard"),  # 2-series
            ("378282246310005", "amex"),
            ("6011111111111117", "discover"),
            ("3530111333300000", "jcb"),
            ("30569309025904", "diners"),
            (luhn_complete("620000000000000"), "unionpay"),
            (luhn_complete("411111111111111111"), "visa"),  # 19 digits
        ],
    )
    def test_known_schemes(self, pan, brand):
        assert d.card_brand(pan) == brand

    @pytest.mark.parametrize(
        "number",
        [
            "1234567812345670",  # Luhn-valid, but no scheme issues under IIN 1
            "411111111111111",  # Visa prefix, 15 digits: not a Visa length
            "550000555555555",  # Mastercard prefix, 15 digits
            "0000000000000000",  # passes Luhn trivially
        ],
    )
    def test_number_outside_scheme_ranges_has_no_brand(self, number):
        assert d.card_brand(number) is None

    def test_scheme_table_is_well_formed(self):
        for scheme in d.SCHEMES:
            assert scheme.lengths <= set(range(13, 20))
            for lo, hi in scheme.prefixes:
                assert lo <= hi and len(str(lo)) == len(str(hi))


class TestTestPans:
    def test_test_pans_are_real_card_shapes(self):
        for pan in d.TEST_PANS:
            assert d.luhn_valid(pan) and d.card_brand(pan)
