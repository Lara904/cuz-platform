# packages/core/tests/test_secret_detection.py
import pytest

from packages.core.secret_detection import is_secret_key, plaintext_secret_keys


@pytest.mark.parametrize(
    "key",
    [
        "password",
        "DB_PASSWORD",
        "dbPassword",
        "master-password",
        "client_secret",
        "secret_string",
        "GITHUB_TOKEN",
        "private_key",
        "AWS_SECRET_ACCESS_KEY",
        "api_key",
        "ApiKey",
    ],
)
def test_secret_like_keys_are_detected(key):
    assert is_secret_key(key) is True


@pytest.mark.parametrize(
    "key",
    [
        "secret_arn",
        "kms_key_id",
        "password_wo_version",
        "token_ref",
        "secret_name",
        "namespace",
        "bucket",
        "SECRET_PATH",
        "password_length",
    ],
)
def test_references_and_unrelated_keys_are_not_secrets(key):
    assert is_secret_key(key) is False


def test_only_non_empty_string_values_count():
    values = {
        "password": "hunter2",
        "api_key": "",
        "manage_master_user_password": True,
        "token": None,
        "secret_arn": "arn:aws:secretsmanager:...",
        "name": "db",
    }
    assert plaintext_secret_keys(values) == ["password"]


def test_never_returns_values():
    keys = plaintext_secret_keys({"password": "hunter2"})
    assert "hunter2" not in keys
