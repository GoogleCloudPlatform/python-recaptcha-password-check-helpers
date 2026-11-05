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

"""Unit tests for EmailAddress."""

import unittest as absltest
from recaptcha_password_check.utils.email_address import EmailAddress


class TestEmailAddress(absltest.TestCase):

  def test_valid_email_extracts_user(self):
    email = EmailAddress("user@example.com")
    self.assertTrue(email.is_valid())
    self.assertEqual(email.get_user(), "user")

  def test_plain_username_not_valid_email(self):
    email = EmailAddress("plain_username")
    self.assertFalse(email.is_valid())
    self.assertEqual(email.get_user(), "plain_username")

  def test_subdomain_email_extracts_user(self):
    email = EmailAddress("user@sub.example.com")
    self.assertTrue(email.is_valid())
    self.assertEqual(email.get_user(), "user")

  def test_email_with_tag(self):
    email = EmailAddress("user+tag@example.com")
    self.assertTrue(email.is_valid())
    self.assertEqual(email.get_user(), "user+tag")

  def test_email_with_multiple_at_signs_splits_at_last_at(self):
    email = EmailAddress("te@st@mail.com")
    self.assertTrue(email.is_valid())
    self.assertEqual(email.get_user(), "te@st")

  def test_empty_string(self):
    email = EmailAddress("")
    self.assertFalse(email.is_valid())
    self.assertEqual(email.get_user(), "")


if __name__ == "__main__":
  absltest.main()
