"""An emulator's key file is read only from its home, only when this user alone could have
written it, and only when it holds one emulator-issued key pair."""

import pytest

from fidelity_tests_runner import minted_credentials


def test_an_aws_issued_key_file_is_refused(tmp_path):
    path = tmp_path / "keys"
    path.write_text("aws_access_key_id=AKIAIOSFODNN7EXAMPLE\naws_secret_access_key=x\n")
    with pytest.raises(ValueError, match="AWS-issued"):
        minted_credentials.read_key_file(path)


def test_a_key_file_with_a_session_token_is_refused(tmp_path):
    path = tmp_path / "keys"
    path.write_text("aws_access_key_id=EMULATORKEY\naws_secret_access_key=x\naws_session_token=t\n")
    with pytest.raises(ValueError, match="AWS-issued"):
        minted_credentials.read_key_file(path)


def test_a_multi_profile_file_is_refused(tmp_path):
    path = tmp_path / "keys"
    path.write_text(
        "[default]\naws_access_key_id=EMULATORKEY\naws_secret_access_key=x\n"
        "[prod]\naws_access_key_id=EMULATORKEY2\naws_secret_access_key=y\n"
    )
    with pytest.raises(ValueError, match="profiles"):
        minted_credentials.read_key_file(path)


def test_an_emulator_default_key_file_is_accepted(tmp_path):
    path = tmp_path / "keys"
    path.write_text("[default]\naws_access_key_id=EMULATORKEY\naws_secret_access_key=s3cret\n")
    creds = minted_credentials.read_key_file(path)
    assert (creds.access_key, creds.secret_key) == ("EMULATORKEY", "s3cret")


def _key_file(
    home, port, text="[default]\naws_access_key_id = test\naws_secret_access_key = test\n"
):
    folder = home / ".aws" / "emulator" / str(port)
    folder.mkdir(parents=True, mode=0o700)
    path = folder / minted_credentials.KEY_FILE
    path.write_text(text)
    path.chmod(0o600)
    return path


@pytest.fixture
def key_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    monkeypatch.setattr(minted_credentials, "key_home", home)
    return home


def test_a_key_file_is_read_from_the_emulators_home(key_home):
    _key_file(key_home, 4566)
    assert minted_credentials.minted_credentials("http://127.0.0.1:4566").access_key == "test"


def test_a_key_file_that_links_outside_the_home_is_not_read(key_home, tmp_path):
    secret = tmp_path / "host-secret"
    secret.write_text("[default]\naws_access_key_id = stolen\naws_secret_access_key = stolen\n")
    folder = key_home / ".aws" / "emulator" / "4566"
    folder.mkdir(parents=True, mode=0o700)
    (folder / minted_credentials.KEY_FILE).symlink_to(secret)
    assert minted_credentials.minted_credentials("http://127.0.0.1:4566") is None


def test_a_key_file_another_user_could_have_written_is_not_read(key_home):
    path = _key_file(key_home, 4566)
    path.parent.chmod(0o770)
    assert minted_credentials.minted_credentials("http://127.0.0.1:4566") is None
    path.parent.chmod(0o700)
    path.chmod(0o666)
    assert minted_credentials.minted_credentials("http://127.0.0.1:4566") is None


def test_a_key_file_swapped_for_a_link_after_the_lookup_is_refused(key_home, tmp_path):
    path = _key_file(key_home, 4566)
    found = minted_credentials.credentials_file(4566, key_home)
    path.unlink()
    path.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(PermissionError, match="is a link"):
        minted_credentials.read_published(found)


def test_a_key_file_that_vanishes_during_the_lookup_sorts_first(key_home):
    assert minted_credentials._mtime(key_home / "gone") == float("-inf")


def test_a_key_file_naming_a_key_twice_is_refused(tmp_path):
    path = tmp_path / "emulator_credentials"
    path.write_text("aws_access_key_id=EMU1\naws_secret_access_key=s\naws_access_key_id=EMU2\n")
    path.chmod(0o600)
    with pytest.raises(ValueError, match="names a key twice"):
        minted_credentials.read_key_file(path)
