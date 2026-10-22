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

"""Unit tests for SensitiveString."""

import unittest as absltest
from recaptcha_password_check.utils.sensitive_string import SensitiveString


class TestSensitiveString(absltest.TestCase):

  def test_get_value(self):
    s = SensitiveString("my_secret_password")
    self.assertEqual(s.get_value(), "my_secret_password")

  def test_redacted_string_representation(self):
    s = SensitiveString("my_secret_password")
    self.assertEqual(str(s), "[REDACTED SENSITIVE STRING]")
    self.assertEqual(repr(s), "[REDACTED SENSITIVE STRING]")
    self.assertNotIn("my_secret_password", str(s))
    self.assertNotIn("my_secret_password", repr(s))

  def test_is_empty(self):
    self.assertTrue(SensitiveString("").is_empty())
    self.assertFalse(SensitiveString("not_empty").is_empty())

  def test_equality(self):
    s1 = SensitiveString("secret")
    s2 = SensitiveString("secret")
    s3 = SensitiveString("different")
    s_unicode1 = SensitiveString("contraseña_🔒")
    s_unicode2 = SensitiveString("contraseña_🔒")
    self.assertEqual(s1, s2)
    self.assertNotEqual(s1, s3)
    self.assertNotEqual(s1, "secret")
    self.assertEqual(s_unicode1, s_unicode2)
    self.assertNotEqual(s1, s_unicode1)

  def test_hash(self):
    s1 = SensitiveString("secret")
    s2 = SensitiveString("secret")
    self.assertEqual(hash(s1), hash(s2))


if __name__ == "__main__":
  absltest.main()
