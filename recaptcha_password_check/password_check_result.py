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

"""Data class representing a password check verification result."""

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .password_check_verification import PasswordCheckVerification

@dataclass
class PasswordCheckResult:
    """Represents a password check result."""
    verification: 'PasswordCheckVerification'
    username: str
    credentials_leaked: bool

    def get_password_check_verification(self) -> 'PasswordCheckVerification':
        return self.verification

    def get_username(self) -> str:
        return self.username

    def are_credentials_leaked(self) -> bool:
        return self.credentials_leaked
