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

"""Utility for computing and representing bit prefixes of byte arrays."""

import math

class BitPrefix:
    """Simple abstraction for computing and handling bit prefixes."""

    def __init__(self, val: int, length: int):
        self._val = val
        self._length = length

    @staticmethod
    def of(full_bytes: bytes, prefix_length: int) -> 'BitPrefix':
        if len(full_bytes) * 8 < prefix_length:
            raise ValueError("prefix_length is too large")

        full_int = int.from_bytes(full_bytes, 'big')
        shift = len(full_bytes) * 8 - prefix_length
        prefix_val = full_int >> shift
        return BitPrefix(prefix_val, prefix_length)

    @property
    def length(self) -> int:
        return self._length

    def to_byte_array(self) -> bytes:
        num_bytes = math.ceil(self._length / 8)
        if num_bytes == 0:
            return b''
        shift = num_bytes * 8 - self._length
        val_shifted = self._val << shift
        return val_shifted.to_bytes(num_bytes, 'big')

    def __str__(self) -> str:
        if self._length == 0:
            return "Empty prefix"
        return f"0b{self._val:0{self._length}b}"
