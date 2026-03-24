"""Reversible pseudonymization using HMAC-based tokenization."""

import hashlib
import hmac


class Pseudonymizer:
    """Reversible tokenization for reproducibility.

    Uses HMAC to generate deterministic pseudonyms.
    Maintains a reverse lookup table for depseudonymization.
    """

    def __init__(self, secret_key: str):
        self._key = secret_key.encode()
        self._reverse_map: dict[str, str] = {}

    def pseudonymize(self, value: str) -> str:
        """Replace a value with a deterministic pseudonym."""
        token_hash = hmac.new(self._key, value.encode(), hashlib.sha256).hexdigest()[:12]
        token = f"PSE-{token_hash}"
        self._reverse_map[token] = value
        return token

    def depseudonymize(self, token: str) -> str | None:
        """Reverse a pseudonym back to the original value.

        Only works if the pseudonym was created in this session.
        """
        return self._reverse_map.get(token)
