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

"""Password check verification session and result evaluation."""

import asyncio
import hmac
from typing import Collection, Optional

from recaptcha_password_check.encryption.supported_curves import SupportedCurve
from recaptcha_password_check.encryption.supported_hashes import HashType
from recaptcha_password_check.encryption.ec_cipher import EcCipher

from .password_check_result import PasswordCheckResult
from .utils import crypto_helper
from .utils.bc_scrypt_generator import BCScryptGenerator
from .utils.sensitive_string import SensitiveString

USERNAME_HASH_PREFIX_LENGTH = 26
EC_CURVE_ID = SupportedCurve.SECP256R1.id

MAX_USERNAME_LENGTH = 1024
MAX_PASSWORD_LENGTH = 1024
MAX_RE_ENCRYPTED_HASH_LENGTH = 128

SCRYPT_GENERATOR = BCScryptGenerator()


class PasswordCheckVerification:
  """Represents a single password check verification attempt."""

  def __init__(self, username: str):
    self.username = username
    self.cipher = EcCipher(EC_CURVE_ID, hash_type=HashType.SHA256)
    self.encrypted_user_credentials_hash: Optional[bytes] = None
    self.lookup_hash_prefix: Optional[bytes] = None

  def get_encrypted_user_credentials_hash(self) -> Optional[bytes]:
    return self.encrypted_user_credentials_hash

  def get_lookup_hash_prefix(self) -> Optional[bytes]:
    return self.lookup_hash_prefix

  async def _initialize(self, password: SensitiveString):
    canonicalized_username = crypto_helper.canonicalize_username(self.username)

    hashed_pair = await asyncio.to_thread(
        crypto_helper.hash_username_password_pair,
        canonicalized_username,
        password,
        SCRYPT_GENERATOR,
    )

    self.encrypted_user_credentials_hash = self.cipher.Encrypt(hashed_pair)

    self.lookup_hash_prefix = await asyncio.to_thread(
        crypto_helper.bucketize_username,
        canonicalized_username,
        USERNAME_HASH_PREFIX_LENGTH,
    )

  @staticmethod
  async def create(
      username: str, password: SensitiveString
  ) -> "PasswordCheckVerification":
    """Creates and initializes a PasswordCheckVerification instance."""
    if not username:
      raise ValueError("Username cannot be empty")
    if len(username.encode("utf-8")) > MAX_USERNAME_LENGTH:
      raise ValueError(
          f"Username length exceeds maximum of {MAX_USERNAME_LENGTH} bytes"
      )
    if password is None or password.is_empty():
      raise ValueError("Password cannot be empty")
    if len(password.get_value().encode("utf-8")) > MAX_PASSWORD_LENGTH:
      raise ValueError(
          f"Password length exceeds maximum of {MAX_PASSWORD_LENGTH} bytes"
      )
    instance = PasswordCheckVerification(username)
    await instance._initialize(password)
    return instance

  def _is_prefix_match(
      self, re_hashed_encrypted_user_credentials_hash: bytes, prefix: bytes
  ) -> bool:
    if not prefix or len(prefix) > len(
        re_hashed_encrypted_user_credentials_hash
    ):
      return False
    return hmac.compare_digest(
        re_hashed_encrypted_user_credentials_hash[: len(prefix)], prefix
    )

  async def verify(
      self,
      re_encrypted_user_credentials_hash: bytes,
      encrypted_leak_match_prefix_list: Collection[bytes],
  ) -> PasswordCheckResult:
    """Verifies whether the user credentials match any leaked prefixes."""
    if not re_encrypted_user_credentials_hash:
      raise ValueError("re_encrypted_user_credentials_hash must be present")
    if len(re_encrypted_user_credentials_hash) > MAX_RE_ENCRYPTED_HASH_LENGTH:
      raise ValueError(
          "re_encrypted_user_credentials_hash length exceeds maximum of"
          f" {MAX_RE_ENCRYPTED_HASH_LENGTH} bytes"
      )
    if encrypted_leak_match_prefix_list is None:
      raise ValueError("encrypted_leak_match_prefix_list cannot be None")

    # Decrypt the server's re-encryption using our key
    server_encrypted_user_credentials_hash = await asyncio.to_thread(
        self.cipher.DecryptReEncryptedId, re_encrypted_user_credentials_hash
    )

    # Re-hash
    re_hashed_encrypted_user_credentials_hash = crypto_helper.hash_blinded_hash(
        server_encrypted_user_credentials_hash
    )

    credentials_leaked = any(
        self._is_prefix_match(re_hashed_encrypted_user_credentials_hash, prefix)
        for prefix in encrypted_leak_match_prefix_list
    )

    return PasswordCheckResult(self, self.username, credentials_leaked)
