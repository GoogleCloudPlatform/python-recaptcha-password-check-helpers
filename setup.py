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

"""Setup script for recaptcha-password-check-helpers."""

import os
from setuptools import find_packages
from setuptools import setup

readme_path = os.path.join(os.path.dirname(__file__), "README.md")
long_description = ""
if os.path.exists(readme_path):
  with open(readme_path, "r", encoding="utf-8") as f:
    long_description = f.read()

setup(
    name="recaptcha-password-check-helpers",
    version="0.1.0",
    description=(
        "Python client library for reCAPTCHA's private password check service"
    ),
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="reCAPTCHA Team",
    author_email="no-reply@google.com",
    url="https://github.com/GoogleCloudPlatform/python-recaptcha-password-check-helpers",
    packages=find_packages(exclude=["*tests*"]),
    py_modules=["ssl_util_build"],
    package_data={
        "recaptcha_password_check.encryption": ["*.c", "*.h"],
    },
    include_package_data=True,
    install_requires=[
        "cffi>=1.15.0",
    ],
    setup_requires=["cffi>=1.15.0"],
    cffi_modules=["ssl_util_build.py:ffibuilder"],
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: Apache Software License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
    ],
    python_requires=">=3.9",
)
