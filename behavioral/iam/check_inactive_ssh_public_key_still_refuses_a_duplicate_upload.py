"""inactive-ssh-public-key-still-refuses-a-duplicate-upload."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "inactive-ssh-public-key-still-refuses-a-duplicate-upload"
GROUP = "credentials"
SERVICES = ["iam"]

_KEY_ID = re.compile(r"APKA[A-Z0-9]{16,17}")


def _refused(fn) -> tuple[str, str]:
    """Return the (code, message) that ``fn`` fails with; raise when it succeeds instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail but returned {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _upload(iam, user: str, body: str) -> str:
    """Upload ``body`` and return its SSHPublicKeyId, which carries IAM's public-key id prefix."""
    key_id = iam.upload_ssh_public_key(UserName=user, SSHPublicKeyBody=body)["SSHPublicKey"]["SSHPublicKeyId"]
    assert _KEY_ID.fullmatch(key_id), f"SSHPublicKeyId {key_id!r} is not APKA and 16-17 uppercase alphanumerics"
    return key_id


def _openssh_key() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    return key.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


def _delete_user(iam, user: str) -> None:
    """Delete the user after any SSH key still on it, including one a refusal failed to block."""
    for key in iam.list_ssh_public_keys(UserName=user)["SSHPublicKeys"]:
        _teardown(lambda k=key["SSHPublicKeyId"]: iam.delete_ssh_public_key(
            UserName=user, SSHPublicKeyId=k), "NoSuchEntity")()
    iam.delete_user(UserName=user)


def _statuses(iam, user: str) -> dict[str, str]:
    keys = iam.list_ssh_public_keys(UserName=user)["SSHPublicKeys"]
    return {k["SSHPublicKeyId"]: k["Status"] for k in keys}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deactivating an SSH key keeps it on the user: the same key is still refused as a duplicate
    while Inactive, a different key is accepted beside it, and the key can be reactivated.
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-behav-sshinact-")
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _delete_user(iam, user), "NoSuchEntity"))

    body = _openssh_key()
    key_id = _upload(iam, user, body)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_ssh_public_key(UserName=user, SSHPublicKeyId=key_id), "NoSuchEntity"))

    iam.update_ssh_public_key(UserName=user, SSHPublicKeyId=key_id, Status="Inactive")
    read = iam.get_ssh_public_key(UserName=user, SSHPublicKeyId=key_id, Encoding="SSH")
    assert read["SSHPublicKey"]["Status"] == "Inactive", (
        f"GetSSHPublicKey status {read['SSHPublicKey']['Status']!r} after deactivation, expected 'Inactive'"
    )

    got = _refused(lambda: iam.upload_ssh_public_key(UserName=user, SSHPublicKeyBody=body))
    expected = ("DuplicateSSHPublicKey", "Duplicate SSH public key uploaded.")
    assert got == expected, f"re-uploading the inactive key gave {got!r}, expected {expected!r}"
    assert _statuses(iam, user) == {key_id: "Inactive"}, (
        f"after the refused upload the user lists {_statuses(iam, user)!r}, expected the one Inactive key"
    )

    fresh_id = _upload(iam, user, _openssh_key())
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_ssh_public_key(UserName=user, SSHPublicKeyId=fresh_id), "NoSuchEntity"))
    assert _statuses(iam, user) == {key_id: "Inactive", fresh_id: "Active"}, (
        f"user lists {_statuses(iam, user)!r}, expected the Inactive key and the new Active one"
    )

    iam.update_ssh_public_key(UserName=user, SSHPublicKeyId=key_id, Status="Active")
    assert _statuses(iam, user) == {key_id: "Active", fresh_id: "Active"}, (
        f"after reactivation the user lists {_statuses(iam, user)!r}, expected both keys Active"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
