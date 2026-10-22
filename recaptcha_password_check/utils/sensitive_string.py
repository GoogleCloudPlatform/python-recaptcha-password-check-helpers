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

"""Wrapper for sensitive string values that redacts string representations."""

import hmac


class SensitiveString:
    """Wraps a string that contains sensitive information."""

    def __init__(self, value: str):
        self._value = value

    def get_value(self) -> str:
        return self._value

    def __str__(self) -> str:
        return "[REDACTED SENSITIVE STRING]"

    def __repr__(self) -> str:
        return self.__str__()

    def is_empty(self) -> bool:
        return not self._value

    def __eq__(self, other) -> bool:
        if isinstance(other, SensitiveString):
            return hmac.compare_digest(
                self._value.encode("utf-8"), other._value.encode("utf-8")
            )
        return False

    def __hash__(self) -> int:
        return hash(self._value)
