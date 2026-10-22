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

"""Scrypt generator implementation using Python's hashlib."""

import hashlib
from .scrypt_generator import ScryptGenerator

class BCScryptGenerator(ScryptGenerator):
    """Scrypt generator using Python's hashlib."""

    def generate(
        self,
        password: bytes,
        salt: bytes,
        cpu_mem_cost: int,
        block_size: int,
        parallelization: int,
        desired_key_length: int,
    ) -> bytes:
        return hashlib.scrypt(
            password,
            salt=salt,
            n=cpu_mem_cost,
            r=block_size,
            p=parallelization,
            dklen=desired_key_length,
        )
