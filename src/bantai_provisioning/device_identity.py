#!/usr/bin/env python3

"""BANTAI Raspberry Pi device identity."""

import base64
import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)


BLE_SERVICE_UUID = "8b7e1000-6d7a-4e9a-9c4e-123456789001"


def get_pi_serial() -> str:
    """Read the Pi serial from device-tree or /proc/cpuinfo."""

    device_tree_serial = Path("/proc/device-tree/serial-number")

    if device_tree_serial.exists():
        serial = device_tree_serial.read_bytes()
        serial = serial.rstrip(b"\x00").decode("ascii").strip()

        if serial and any(c != "0" for c in serial):
            return serial.lower()

    cpuinfo = Path("/proc/cpuinfo").read_text()

    for line in cpuinfo.splitlines():
        if line.lower().startswith("serial"):
            _, value = line.split(":", 1)
            serial = value.strip()

            if serial and any(c != "0" for c in serial):
                return serial.lower()

    raise RuntimeError(
        "Could not obtain a valid Raspberry Pi serial number."
    )


def load_or_create_key(state_dir: Path) -> Ed25519PrivateKey:
    """Load the persistent device key or generate it once."""

    state_dir.mkdir(parents=True, exist_ok=True)
    state_dir.chmod(0o700)

    key_path = state_dir / "device_ed25519.key"

    if key_path.exists():
        if key_path.is_symlink():
            raise RuntimeError("Device key must not be a symlink.")

        if key_path.stat().st_mode & 0o077:
            raise RuntimeError(
                "Private key permissions are too permissive. "
                "Run chmod 600 on the key file."
            )

        raw_key = key_path.read_bytes()

        if len(raw_key) != 32:
            raise RuntimeError("Invalid Ed25519 private key file.")

        return Ed25519PrivateKey.from_private_bytes(raw_key)

    # Generate a unique device key.
    private_key = Ed25519PrivateKey.generate()

    raw_key = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )

    # Exclusive creation prevents silently overwriting an existing key.
    fd = os.open(
        key_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )

    try:
        with os.fdopen(fd, "wb") as file:
            file.write(raw_key)
            file.flush()
            os.fsync(file.fileno())
    except Exception:
        key_path.unlink(missing_ok=True)
        raise

    return private_key


def load_or_create_setup_token(
    state_dir: Path,
    setup_token: str | None = None,
) -> str:
    """Load the permanent setup token, creating it once if needed."""
    state_dir.mkdir(parents=True, exist_ok=True)
    state_dir.chmod(0o700)
    token_path = state_dir / "setup_token.txt"

    if setup_token is not None and not setup_token.strip():
        raise ValueError("Setup token must not be empty")

    while True:
        if token_path.is_symlink():
            raise RuntimeError("Setup token file must not be a symlink.")

        try:
            fd = os.open(
                token_path,
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
            )
        except FileNotFoundError:
            token = setup_token or secrets.token_urlsafe(32)
            try:
                fd = os.open(
                    token_path,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
            except FileExistsError:
                continue

            try:
                with os.fdopen(fd, "w", encoding="utf-8") as file:
                    file.write(token + "\n")
                    file.flush()
                    os.fsync(file.fileno())
            except Exception:
                token_path.unlink(missing_ok=True)
                raise
            return token

        with os.fdopen(fd, "r", encoding="utf-8") as file:
            token_stat = os.fstat(file.fileno())
            if os.name == "posix" and token_stat.st_mode & 0o077:
                raise RuntimeError(
                    "Setup token permissions are too permissive. "
                    "Run chmod 600 on the token file."
                )
            token = file.read().strip()

        if not token:
            raise RuntimeError("Setup token file is empty.")
        if setup_token is not None and not hmac.compare_digest(
            token,
            setup_token,
        ):
            raise RuntimeError(
                "The supplied setup token does not match the persisted token."
            )
        return token


def build_identity(state_dir: Path) -> dict:
    """Build the persistent device identity and setup credential for its QR."""

    serial = get_pi_serial()
    private_key = load_or_create_key(state_dir)
    setup_token = load_or_create_setup_token(state_dir)

    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    public_key_b64 = base64.b64encode(public_key).decode("ascii")

    fingerprint = hashlib.sha256(public_key).hexdigest()

    identity = {
        "version": 1,
        "device_id": f"BANTAI-{serial}",
        "ble_service_uuid": BLE_SERVICE_UUID,
        "public_key": public_key_b64,
        "key_fingerprint": fingerprint,
        "setup_token": setup_token,
    }

    return identity


def main():
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=Path.home() / ".local/state/bantai-provisioning",
    )
    parser.add_argument(
        "--qr-out",
        type=Path,
        default=Path("output/device-identity.png"),
    )

    args = parser.parse_args()

    identity = build_identity(args.state_dir)

    # This QR contains the persistent setup token and should be protected.
    import qrcode

    args.qr_out.parent.mkdir(parents=True, exist_ok=True)

    payload = json.dumps(
        identity,
        separators=(",", ":"),
        sort_keys=True,
    )

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_Q,
        box_size=10,
        border=4,
    )

    qr.add_data(payload)
    qr.make(fit=True)

    image = qr.make_image(fill_color="black", back_color="white")
    image.save(args.qr_out)

    print(f"Device ID: {identity['device_id']}")
    print(f"BLE service UUID: {identity['ble_service_uuid']}")
    print(f"Public key fingerprint: {identity['key_fingerprint']}")
    print(f"QR code saved to: {args.qr_out}")
    print("Private key remains on the Raspberry Pi.")
    print("Protect this QR: it contains the permanent setup token.")


if __name__ == "__main__":
    main()
