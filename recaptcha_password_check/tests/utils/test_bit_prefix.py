# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Unit tests for BitPrefix."""

import unittest as absltest
from recaptcha_password_check.utils.bit_prefix import BitPrefix


class TestBitPrefix(absltest.TestCase):

  def test_handles_multiple_bytes(self):
    prefix = BitPrefix.of(bytes([0b11111111, 0b01010101]), 9)
    self.assertEqual(prefix.length, 9)
    self.assertEqual(str(prefix), "0b111111110")

  def test_handles_byte_boundary(self):
    prefix = BitPrefix.of(bytes([0b11111111, 0b01010101]), 8)
    self.assertEqual(prefix.length, 8)
    self.assertEqual(str(prefix), "0b11111111")

  def test_handles_leading_zeros(self):
    prefix = BitPrefix.of(bytes([0b00000000, 0b01010101]), 9)
    self.assertEqual(prefix.length, 9)
    self.assertEqual(str(prefix), "0b000000000")

  def test_handles_single_bit_prefix(self):
    prefix = BitPrefix.of(bytes([0b11111111]), 1)
    self.assertEqual(prefix.length, 1)
    self.assertEqual(str(prefix), "0b1")

  def test_handles_zero_length(self):
    prefix = BitPrefix.of(bytes([0b11111111]), 0)
    self.assertEqual(prefix.length, 0)
    self.assertEqual(str(prefix), "Empty prefix")
    self.assertEqual(prefix.to_byte_array(), b"")

  def test_handles_empty_bytes(self):
    prefix = BitPrefix.of(b"", 0)
    self.assertEqual(prefix.length, 0)
    self.assertEqual(str(prefix), "Empty prefix")
    self.assertEqual(prefix.to_byte_array(), b"")

  def test_prefix_length_too_large_raises_value_error(self):
    with self.assertRaises(ValueError):
      BitPrefix.of(b"", 1)
    with self.assertRaises(ValueError):
      BitPrefix.of(bytes([0xFF]), 9)

  def test_to_byte_array_masks_properly(self):
    prefix = BitPrefix.of(bytes([0xCE, 0x8C, 0x59, 0xDF]), 26)
    self.assertEqual(prefix.to_byte_array(), bytes([0xCE, 0x8C, 0x59, 0xC0]))

  def test_to_byte_array_short_prefix(self):
    prefix = BitPrefix.of(bytes([0xCE, 0x8C, 0x59, 0xDF]), 12)
    self.assertEqual(prefix.to_byte_array(), bytes([0xCE, 0x80]))


if __name__ == "__main__":
  absltest.main()
