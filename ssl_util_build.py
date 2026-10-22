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

"""CFFI builder for ssl_util."""

import os
import sys
import cffi

ffibuilder = cffi.FFI()

base_dir = os.path.dirname(__file__)
encryption_dir = os.path.join(
    base_dir, "recaptcha_password_check", "encryption"
)

cdef_path = os.path.join(encryption_dir, "ssl_util_cffi_cdef.h")
source_path = os.path.join(encryption_dir, "ssl_util_cffi.c")

extra_compile_args = []
extra_link_args = []

if sys.platform != "win32":
  extra_compile_args.extend([
      "-fPIC",
      "-fstack-protector-strong",
      "-Wformat",
      "-Wformat-security",
  ])
if sys.platform.startswith("linux"):
  extra_link_args.extend([
      "-Wl,-z,relro,-z,now",
      "-Wl,-z,noexecstack",
  ])

with open(cdef_path, "r") as f:
  ffibuilder.cdef(f.read())

with open(source_path, "r") as f:
  ffibuilder.set_source(
      "recaptcha_password_check.encryption._ssl_util_cffi",
      f.read(),
      libraries=["crypto"],
      extra_compile_args=extra_compile_args,
      extra_link_args=extra_link_args,
  )

if __name__ == "__main__":
  ffibuilder.compile(verbose=True)
