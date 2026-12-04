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

"""Cryptographic helper functions for password check hashing and canonicalization."""

import hashlib
import math
from .sensitive_string import SensitiveString
from .email_address import EmailAddress
from .scrypt_generator import ScryptGenerator
from .bit_prefix import BitPrefix
from .message_stripping_exception import MessageStrippingException

SCRYPT_PASSWORD_HASH_CPU_MEM_COST = 2**12
SCRYPT_PASSWORD_HASH_BLOCK_SIZE = 8
SCRYPT_PASSWORD_HASH_PARALLELIZATION = 1
SCRYPT_PASSWORD_HASH_KEY_LENGTH = 32

PASSWORD_HASH_CONSTANT_SALT = bytes.fromhex(
    "30762AD23F7BA19BF8E342FCA1A78D06E66BE4DBB84F8153C503C8DBBDDEA520"
)
USERNAME_HASH_CONSTANT_SALT = bytes.fromhex(
    "C494A395F8C0E23EA9230478702C7218565499B3E921186C211A01223C454AFA"
)

def hash_username(canonicalized_username: str) -> bytes:
    hasher = hashlib.sha256()
    hasher.update(canonicalized_username.encode('utf-8'))
    hasher.update(USERNAME_HASH_CONSTANT_SALT)
    return hasher.digest()

def hash_username_password_pair(
    canonicalized_username: str,
    password: SensitiveString,
    scrypt_generator: ScryptGenerator,
) -> bytes:
    username_bytes = canonicalized_username.encode('utf-8')
    password_bytes = password.get_value().encode('utf-8')

    plaintext = username_bytes + password_bytes
    salt = username_bytes + PASSWORD_HASH_CONSTANT_SALT

    try:
        return scrypt_generator.generate(
            plaintext,
            salt,
            SCRYPT_PASSWORD_HASH_CPU_MEM_COST,
            SCRYPT_PASSWORD_HASH_BLOCK_SIZE,
            SCRYPT_PASSWORD_HASH_PARALLELIZATION,
            SCRYPT_PASSWORD_HASH_KEY_LENGTH,
        )
    except Exception as e:
        raise MessageStrippingException("Computing the password hash failed.", e) from None


_ASCII_LOWER_TRANS = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
)


def canonicalize_username(username: str) -> str:
  email = EmailAddress(username)
  if email.is_valid():
    username = email.get_user()
  return username.replace(".", "").translate(_ASCII_LOWER_TRANS)

def bucketize_username(canonicalized_username: str, prefix_length: int) -> bytes:
    hashed = hash_username(canonicalized_username)
    prefix = BitPrefix.of(hashed, prefix_length)
    return prefix.to_byte_array()

def hash_blinded_hash(blinded_hash: bytes) -> bytes:
    return hashlib.sha256(blinded_hash).digest()
