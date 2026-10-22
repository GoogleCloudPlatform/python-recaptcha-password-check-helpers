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

"""Utility for parsing and extracting usernames from email addresses."""


class EmailAddress:
    """Simple utility class to extract a username from an email address."""

    def __init__(self, email_address: str):
        self._email_address = email_address
        self._is_valid = "@" in email_address
        if self._is_valid:
            self._username = email_address.split("@", 1)[0]
        else:
            self._username = email_address

    def is_valid(self) -> bool:
        return self._is_valid

    def get_user(self) -> str:
        return self._username
