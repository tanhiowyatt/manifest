"""Logging (secret masking) — no network."""

from threatmon.logging_setup import mask_secrets

# Deliberately fake token: Telegram format, to check masking.
TOKEN = "123456789:" + "FAKE_TOKEN_FOR_TESTS_" + "x" * 14


def test_mask_secrets_hides_keys_and_bot_token():
    text = f"GET https://api.telegram.org/bot{TOKEN}/sendMessage key=SECRETKEY123"
    masked = mask_secrets(text, ["SECRETKEY123"])
    assert TOKEN not in masked and "SECRETKEY123" not in masked
