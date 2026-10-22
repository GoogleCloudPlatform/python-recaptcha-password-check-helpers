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

"""Unit tests for MessageStrippingException."""

import unittest as absltest
from recaptcha_password_check.utils.message_stripping_exception import MessageStrippingException


class TestMessageStrippingException(absltest.TestCase):

  def test_strips_cause_content(self):
    result = ""
    sensitive_data = "Sensitive data"
    try:
      try:
        raise RuntimeError(sensitive_data)
      except RuntimeError as cause:
        raise MessageStrippingException('My exception', cause)
    except MessageStrippingException as e:
      result = str(e)

    self.assertNotIn(sensitive_data, result)
    self.assertIn("My exception", result)
    self.assertIn(type(RuntimeError()).__name__, result)


if __name__ == "__main__":
  absltest.main()
