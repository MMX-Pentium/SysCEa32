#!/usr/bin/env python3
"""Unit tests for A32 direct and 8-byte-stack-aligning veneer helpers."""

import os
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "scripts"))

import wce_compat  # noqa: E402


class TestA32Veneers(unittest.TestCase):
    def test_direct_veneer_validation(self) -> None:
        valid = (0xE59FC000, 0xE12FFF1C, 0x10001235)
        self.assertTrue(wce_compat.is_direct_a32_veneer(valid))
        self.assertTrue(wce_compat.is_valid_a32_veneer(valid))
        self.assertFalse(wce_compat.is_align_a32_veneer(valid))

        zero_target = (0xE59FC000, 0xE12FFF1C, 0x00000000)
        self.assertFalse(wce_compat.is_direct_a32_veneer(zero_target))
        self.assertFalse(wce_compat.is_valid_a32_veneer(zero_target))

    def test_aligning_veneer_validation_and_branch_decode(self) -> None:
        # Helper at RVA 0x1000, first veneer at RVA 0x1074 (+116 bytes),
        # branch instruction at RVA 0x1080 (+128 bytes): delta = 0x1000 - (0x1080 + 8) = -136 = -34 words.
        imm24 = (-34) & 0xFFFFFF
        b_word = 0xEA000000 | imm24
        valid = (0xE59FC008, 0xE31D0004, 0x012FFF1C, b_word, 0x10005679)
        self.assertTrue(wce_compat.is_align_a32_veneer(valid))
        self.assertTrue(wce_compat.is_valid_a32_veneer(valid))
        self.assertFalse(wce_compat.is_direct_a32_veneer(valid))
        self.assertEqual(wce_compat.decode_a32_branch_target(0x1080, b_word), 0x1000)

        # Non-branch word at slot 3 must be rejected.
        bad_opcode = (0xE59FC008, 0xE31D0004, 0x012FFF1C, 0xE1A00000, 0x10005679)
        self.assertFalse(wce_compat.is_align_a32_veneer(bad_opcode))
        self.assertFalse(wce_compat.is_valid_a32_veneer(bad_opcode))
        self.assertIsNone(wce_compat.decode_a32_branch_target(0x1080, 0xE1A00000))

        # Null target pointer must be rejected.
        zero_target = (0xE59FC008, 0xE31D0004, 0x012FFF1C, b_word, 0x00000000)
        self.assertFalse(wce_compat.is_align_a32_veneer(zero_target))
        self.assertFalse(wce_compat.is_valid_a32_veneer(zero_target))

        # Both __wce_a32_align_call0 and __wce_a32_align_call prologues are recognized.
        self.assertIn((0xE52DE004, 0xE12FFF3C), wce_compat.A32_ALIGN_HELPER_PROLOGUES)
        self.assertIn((0xE92D43F0, 0xE28D401C), wce_compat.A32_ALIGN_HELPER_PROLOGUES)


if __name__ == "__main__":
    unittest.main()
