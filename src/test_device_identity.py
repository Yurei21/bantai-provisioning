import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import bantai_provisioning.device_identity as device_identity


def test_setup_token_is_persistent_and_rejects_mismatched_override(tmp_path):
    token = device_identity.load_or_create_setup_token(tmp_path, "permanent-token")

    assert token == "permanent-token"
    assert device_identity.load_or_create_setup_token(tmp_path) == token
    with pytest.raises(RuntimeError, match="does not match"):
        device_identity.load_or_create_setup_token(tmp_path, "different-token")


def test_identity_qr_payload_fields_remain_stable(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    monkeypatch.setattr(device_identity, "get_pi_serial", lambda: "serial-123")
    monkeypatch.setattr(device_identity, "load_or_create_key", lambda _: key)

    first_identity = device_identity.build_identity(tmp_path)
    second_identity = device_identity.build_identity(tmp_path)

    assert first_identity == second_identity
    assert first_identity["device_id"] == "BANTAI-serial-123"
    assert first_identity["setup_token"] == (
        tmp_path / "setup_token.txt"
    ).read_text().strip()
