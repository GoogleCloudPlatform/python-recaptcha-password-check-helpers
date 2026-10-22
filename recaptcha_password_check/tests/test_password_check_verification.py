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

"""Unit tests for PasswordCheckVerification."""

import asyncio
from typing import Collection, List
import unittest as absltest

from recaptcha_password_check.encryption.supported_curves import SupportedCurve
from recaptcha_password_check.encryption.supported_hashes import HashType
from recaptcha_password_check.encryption.ec_cipher import EcCipher
from recaptcha_password_check.password_check_verification import PasswordCheckVerification
from recaptcha_password_check.password_check_verifier import PasswordCheckVerifier
from recaptcha_password_check.utils import crypto_helper
from recaptcha_password_check.utils.bc_scrypt_generator import BCScryptGenerator
from recaptcha_password_check.utils.sensitive_string import SensitiveString

TEST_USERNAME = "foo"
TEST_PASSWORD = "bar"
EC_CURVE_ID = SupportedCurve.SECP256R1.id
SCRYPT_GENERATOR = BCScryptGenerator()


class Credentials:

  def __init__(self, username: str, password: str):
    self.username = username
    self.password = password


TEST_MATCHING_USERNAME_LIST = [
    Credentials(TEST_USERNAME, TEST_PASSWORD),
    Credentials("baz", "pass"),
]
TEST_NOT_MATCHING_USERNAME_LIST = [
    Credentials("foo", "diff_password"),
    Credentials("baz", "pass"),
]


class TestPasswordCheckVerification(absltest.TestCase):

  def setUp(self):
    super().setUp()
    self.verifier = PasswordCheckVerifier()
    self.loop = asyncio.new_event_loop()
    asyncio.set_event_loop(self.loop)

  def tearDown(self):
    self.loop.close()
    super().tearDown()

  def _create_verification(self) -> PasswordCheckVerification:
    return self.loop.run_until_complete(
        self.verifier.create_verification(TEST_USERNAME, TEST_PASSWORD)
    )

  def _server_encrypt_and_rehash(
      self, server_cipher: EcCipher, credentials: Credentials
  ) -> bytes:
    hashed_pair = crypto_helper.hash_username_password_pair(
        crypto_helper.canonicalize_username(credentials.username),
        SensitiveString(credentials.password),
        SCRYPT_GENERATOR,
    )
    server_encrypted = server_cipher.Encrypt(hashed_pair)
    return crypto_helper.hash_blinded_hash(server_encrypted)

  def _create_test_server_response(
      self,
      verification: PasswordCheckVerification,
      credentials_list: List[Credentials],
  ):
    server_cipher = EcCipher(EC_CURVE_ID, hash_type=HashType.SHA256)
    server_re_encrypted_lookup_hash = server_cipher.ReEncrypt(
        verification.get_encrypted_user_credentials_hash()
    )

    encrypted_leak_match_prefix_test_list = []
    for creds in credentials_list:
      rehashed = self._server_encrypt_and_rehash(server_cipher, creds)
      encrypted_leak_match_prefix_test_list.append(rehashed[:20])

    return server_re_encrypted_lookup_hash, encrypted_leak_match_prefix_test_list

  def test_verify_returns_leak(self):
    verification = self._create_verification()
    server_re_encrypted, leak_prefixes = self._create_test_server_response(
        verification, TEST_MATCHING_USERNAME_LIST
    )
    result = self.loop.run_until_complete(
        self.verifier.verify(verification, server_re_encrypted, leak_prefixes)
    )
    self.assertTrue(result.are_credentials_leaked())

  def test_verify_returns_no_leak(self):
    verification = self._create_verification()
    server_re_encrypted, leak_prefixes = self._create_test_server_response(
        verification, TEST_NOT_MATCHING_USERNAME_LIST
    )
    result = self.loop.run_until_complete(
        self.verifier.verify(verification, server_re_encrypted, leak_prefixes)
    )
    self.assertFalse(result.are_credentials_leaked())

  def test_verify_empty_encrypted_leak_match_prefix_returns_no_leak(self):
    verification = self._create_verification()
    server_re_encrypted, leak_prefixes = self._create_test_server_response(
        verification, []
    )
    result = self.loop.run_until_complete(
        self.verifier.verify(verification, server_re_encrypted, leak_prefixes)
    )
    self.assertFalse(result.are_credentials_leaked())

  def test_verify_null_re_encrypted_lookup_hash_throws_exception(self):
    verification = self._create_verification()
    with self.assertRaises(ValueError):
      self.loop.run_until_complete(self.verifier.verify(verification, b"", []))

  def test_verify_null_encrypted_leak_match_prefix_list_throws_exception(self):
    verification = self._create_verification()
    with self.assertRaises(ValueError):
      self.loop.run_until_complete(
          self.verifier.verify(verification, b"test", None)
      )

  def test_verify_excessive_re_encrypted_lookup_hash_throws_exception(self):
    verification = self._create_verification()
    with self.assertRaises(ValueError):
      self.loop.run_until_complete(
          self.verifier.verify(verification, b"x" * 129, [])
      )


if __name__ == "__main__":
  absltest.main()
