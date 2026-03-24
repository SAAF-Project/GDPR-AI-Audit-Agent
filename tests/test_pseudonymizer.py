from gdpr_agent.pseudonymizer import Pseudonymizer


def test_pseudonymize_returns_token():
    ps = Pseudonymizer(secret_key="test-key-123")
    token = ps.pseudonymize("Hans Mueller")
    assert token != "Hans Mueller"
    assert token.startswith("PSE-")


def test_pseudonymize_is_deterministic():
    ps = Pseudonymizer(secret_key="test-key-123")
    token1 = ps.pseudonymize("Hans Mueller")
    token2 = ps.pseudonymize("Hans Mueller")
    assert token1 == token2


def test_pseudonymize_different_values_different_tokens():
    ps = Pseudonymizer(secret_key="test-key-123")
    token1 = ps.pseudonymize("Hans Mueller")
    token2 = ps.pseudonymize("Maria Schmidt")
    assert token1 != token2


def test_depseudonymize_reverses():
    ps = Pseudonymizer(secret_key="test-key-123")
    token = ps.pseudonymize("Hans Mueller")
    original = ps.depseudonymize(token)
    assert original == "Hans Mueller"


def test_depseudonymize_unknown_token_returns_none():
    ps = Pseudonymizer(secret_key="test-key-123")
    result = ps.depseudonymize("PSE-unknown")
    assert result is None


def test_different_keys_different_tokens():
    ps1 = Pseudonymizer(secret_key="key-1")
    ps2 = Pseudonymizer(secret_key="key-2")
    token1 = ps1.pseudonymize("Hans Mueller")
    token2 = ps2.pseudonymize("Hans Mueller")
    assert token1 != token2
