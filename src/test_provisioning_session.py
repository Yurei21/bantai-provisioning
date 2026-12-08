import json

from bantai_provisioning.provisioning_session import (
    HotspotConfig,
    ProvisioningSession,
)


class _FakeHandshake:
    user_id = "rider-123"
    device_id = "BANTAI-PI-123"

    def encrypt_server_message(self, payload):
        return json.dumps(payload).encode("utf-8")


def test_authenticated_user_id_is_saved_with_hotspot_credentials(tmp_path):
    hotspot_config = HotspotConfig(tmp_path)
    session = ProvisioningSession(_FakeHandshake(), hotspot_config)
    session._connect_to_hotspot = lambda ssid, password: False

    response = session._handle_hotspot_credentials({
        "ssid": "rider-hotspot",
        "password": "test-password",
    })

    assert json.loads(response)["success"] is False
    credentials = hotspot_config.get_credentials()
    assert credentials["user_id"] == "rider-123"
    assert credentials["device_id"] == "BANTAI-PI-123"
