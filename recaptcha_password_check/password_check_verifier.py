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

"""Main entry point for creating and verifying password check requests."""

import asyncio
from typing import List, Collection

from .utils.sensitive_string import SensitiveString
from .password_check_verification import PasswordCheckVerification
from .password_check_result import PasswordCheckResult

class PasswordCheckVerifier:
    """Main class to build and verify password check requests."""

    def __init__(self):
        pass

    async def create_verification(self, username: str, password: str) -> PasswordCheckVerification:
        if not username:
            raise ValueError("Username cannot be empty")
        if not password:
            raise ValueError("Password cannot be empty")

        sensitive_password = SensitiveString(password)
        return await PasswordCheckVerification.create(username, sensitive_password)

    async def verify(
        self,
        verification: PasswordCheckVerification,
        re_encrypted_lookup_hash: bytes,
        encrypted_leak_match_prefix_list: Collection[bytes],
    ) -> PasswordCheckResult:
        return await verification.verify(re_encrypted_lookup_hash, encrypted_leak_match_prefix_list)
