# reCAPTCHA Password Check Helpers (Python)

Python client library for reCAPTCHA's
[private password check API](https://cloud.google.com/recaptcha-enterprise/docs/check-passwords).
It exposes functionality to make password leak check requests in a private
manner (i.e. credentials are sent encrypted and the server cannot—and doesn't
need to—decrypt them).

## Installation

Install the package using pip:

```bash
pip install recaptcha-password-check-helpers
```

### Requirements
- Python 3.9+
- A C compiler (`gcc` or `clang`), Python development headers (e.g. `python3-dev`), and OpenSSL development headers (`libcrypto`, e.g. `libssl-dev` on Debian/Ubuntu or `openssl` via Homebrew on macOS) to build the CFFI extension when installing from source.

## Usage

The library uses `asyncio` for non-blocking execution of cryptographic operations.

```python
import asyncio
from recaptcha_password_check import PasswordCheckVerifier

async def check_password():
    # 1. Create a verifier instance
    verifier = PasswordCheckVerifier()

    # 2. Create a verification attempt for the credentials
    # This canonicalizes the username, hashes the pair, and encrypts it
    verification = await verifier.create_verification("user@example.com", "password123")

    # 3. Extract the parameters to send to the reCAPTCHA API
    lookup_hash_prefix = verification.get_lookup_hash_prefix()
    encrypted_user_credentials_hash = verification.get_encrypted_user_credentials_hash()

    # 4. Create an assessment request to reCAPTCHA Enterprise API
    # Send `lookup_hash_prefix` and `encrypted_user_credentials_hash` in the request.
    # See: https://cloud.google.com/recaptcha-enterprise/docs/create-assessment

    # 5. Assume you received the response from reCAPTCHA API:
    # - re_encrypted_user_credentials_hash (bytes)
    # - encrypted_leak_match_prefix_list (list of bytes)
    re_encrypted = b"..." 
    leak_prefixes = [b"...", b"..."]

    # 6. Verify the response
    result = await verifier.verify(
        verification,
        re_encrypted,
        leak_prefixes
    )

    # 7. Check if leaked
    if result.are_credentials_leaked():
        print("Warning: Credentials are part of a known leak!")
    else:
        print("Credentials are safe.")

asyncio.run(check_password())
```
