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

"""Unit tests for crypto_helper."""

import unittest as absltest
from recaptcha_password_check.utils import crypto_helper
from recaptcha_password_check.utils.bc_scrypt_generator import BCScryptGenerator
from recaptcha_password_check.utils.message_stripping_exception import MessageStrippingException
from recaptcha_password_check.utils.scrypt_generator import ScryptGenerator
from recaptcha_password_check.utils.sensitive_string import SensitiveString


class TestCryptoHelper(absltest.TestCase):
  """Cross-language regression tests matching Java and TypeScript test vectors."""

  def setUp(self):
    super().setUp()
    self.scrypt_generator = BCScryptGenerator()

  def test_hash_username(self):
    username_hash = crypto_helper.hash_username("jonsnow")
    self.assertEqual(
        username_hash.hex().upper(),
        "3D70D37BFC1A3D8145E6C7A3A4D7927661C1E8DF82BD0C9F619AA3C996EC4CB3",
    )

  def test_hash_username_password_pair(self):
    pair_hash = crypto_helper.hash_username_password_pair(
        "jonsnow", SensitiveString("Targaryen"), self.scrypt_generator
    )
    self.assertEqual(
        pair_hash.hex().upper(),
        "F6E6FDB323AF6F3D0310BB300E5A786B39A9A387C2EDDECDFE184BF22330B272",
    )

  def test_canonicalize_username_ascii(self):
    self.assertEqual(crypto_helper.canonicalize_username("test"), "test")

  def test_canonicalize_username_uppercase(self):
    self.assertEqual(crypto_helper.canonicalize_username("Test"), "test")

  def test_canonicalize_username_international_chars_not_lowercased(self):
    self.assertEqual(crypto_helper.canonicalize_username("Öl"), "Öl")

  def test_canonicalize_username_dots_stripped(self):
    self.assertEqual(
        crypto_helper.canonicalize_username("test.test"), "testtest"
    )

  def test_canonicalize_username_multiple_dots_stripped(self):
    self.assertEqual(
        crypto_helper.canonicalize_username("a.b.c@example.com"), "abc"
    )

  def test_canonicalize_username_multiple_at_signs(self):
    self.assertEqual(
        crypto_helper.canonicalize_username("te@st@mail.com"), "te@st"
    )

  def test_canonicalize_username_host_stripped(self):
    self.assertEqual(
        crypto_helper.canonicalize_username("test@example.com"), "test"
    )

  def test_canonicalize_username_special_chars(self):
    self.assertEqual(
        crypto_helper.canonicalize_username("äöü日本語العَرَبِيَّة"),
        "äöü日本語العَرَبِيَّة",
    )

  def test_canonicalize_username_i18n_email(self):
    self.assertEqual(
        crypto_helper.canonicalize_username("例え@例え.テスト"), "例え"
    )

  def test_bucketize_username(self):
    bucket = crypto_helper.bucketize_username("leakedusername", 26)
    self.assertEqual(bucket, bytes([0xCE, 0x8C, 0x59, 0xC0]))

  def test_hash_username_password_pair_suppresses_exception_context(self):
    class FailingScryptGenerator(ScryptGenerator):

      def generate(
          self,
          password,
          salt,
          cpu_mem_cost,
          block_size,
          parallelization,
          desired_key_length,
      ):
        msg = "secret_password_in_error"
        raise ValueError(msg)

    with self.assertRaises(MessageStrippingException) as ctx:
      crypto_helper.hash_username_password_pair(
          "jonsnow", SensitiveString("Targaryen"), FailingScryptGenerator()
      )
    self.assertNotIn("secret_password_in_error", str(ctx.exception))
    self.assertIsNone(ctx.exception.__cause__)
    self.assertTrue(ctx.exception.__suppress_context__)


if __name__ == "__main__":
  absltest.main()
