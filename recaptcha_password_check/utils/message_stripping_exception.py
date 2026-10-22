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

"""Exception wrapper that strips sensitive cause messages from tracebacks."""

import traceback


class MessageStrippingException(RuntimeError):
  """A runtime exception that omits messages from cause tracebacks."""

  def __init__(self, message: str, cause: Exception):
    self.message = message
    self.cause = cause
    super().__init__(self._format_message())

  def _format_message(self) -> str:
    first_line = f"{type(self.cause).__name__}\n"
    if self.cause.__traceback__ is not None:
      frames = "".join(traceback.format_tb(self.cause.__traceback__))
    else:
      frames = ""
    return f"{self.message}\nOriginal stack trace:\n{first_line}{frames}"
