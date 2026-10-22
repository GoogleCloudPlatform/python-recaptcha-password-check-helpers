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

"""Unit tests for PasswordCheckVerifier."""

import asyncio
import unittest as absltest
from recaptcha_password_check.password_check_verifier import PasswordCheckVerifier

class TestPasswordCheckVerifier(absltest.TestCase):
    def setUp(self):
        super().setUp()
        self.verifier = PasswordCheckVerifier()

    def test_create_verification_succeeds(self):
        async def run_test():
            verification = await self.verifier.create_verification("username", "password")
            self.assertIsNotNone(verification.get_encrypted_user_credentials_hash())
            self.assertTrue(len(verification.get_encrypted_user_credentials_hash()) > 0)
            self.assertIsNotNone(verification.get_lookup_hash_prefix())
            self.assertTrue(len(verification.get_lookup_hash_prefix()) > 0)
        asyncio.run(run_test())

    def test_create_verification_with_empty_username(self):
        async def run_test():
            with self.assertRaises(ValueError):
                await self.verifier.create_verification("", "password")
        asyncio.run(run_test())

    def test_create_verification_with_empty_password(self):
        async def run_test():
            with self.assertRaises(ValueError):
                await self.verifier.create_verification("username", "")
        asyncio.run(run_test())

    def test_create_verification_with_excessive_username_length(self):
        async def run_test():
            with self.assertRaises(ValueError):
                await self.verifier.create_verification("u" * 1025, "password")
        asyncio.run(run_test())

    def test_create_verification_with_excessive_password_length(self):
        async def run_test():
            with self.assertRaises(ValueError):
                await self.verifier.create_verification("username", "p" * 1025)
        asyncio.run(run_test())

if __name__ == '__main__':
    absltest.main()
