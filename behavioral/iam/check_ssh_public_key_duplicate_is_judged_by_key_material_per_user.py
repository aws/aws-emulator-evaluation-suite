"""ssh-public-key-duplicate-is-judged-by-key-material-per-user."""
from __future__ import annotations

import base64
import hashlib
import re

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "ssh-public-key-duplicate-is-judged-by-key-material-per-user"
GROUP = "credentials"
SERVICES = ["iam"]

_DUPLICATE = ("DuplicateSSHPublicKey", "Duplicate SSH public key uploaded.")
_KEY_ID = re.compile(r"APKA[A-Z0-9]{16,17}")


def _shaped_id(key: dict) -> str:
    """The SSHPublicKeyId of an uploaded key, which carries IAM's public-key id prefix."""
    key_id = key["SSHPublicKeyId"]
    assert _KEY_ID.fullmatch(key_id), f"SSHPublicKeyId {key_id!r} is not APKA and 16-17 uppercase alphanumerics"
    return key_id


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the upload to be refused, but it succeeded: {result!r}")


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


def _make_user(ctx, iam, prefix: str) -> str:
    """Create a tagged user whose cleanup first removes every SSH key it holds."""
    name = ctx.unique_name(prefix)
    iam.create_user(UserName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])

    def drop() -> None:
        for key in iam.list_ssh_public_keys(UserName=name)["SSHPublicKeys"]:
            _teardown(lambda k=key["SSHPublicKeyId"]: iam.delete_ssh_public_key(
                UserName=name, SSHPublicKeyId=k), "NoSuchEntity")()
        iam.delete_user(UserName=name)

    ctx.on_cleanup(_teardown(drop, "NoSuchEntity"))
    return name


def _key_ids(iam, user: str) -> list[str]:
    return sorted(k["SSHPublicKeyId"] for k in iam.list_ssh_public_keys(UserName=user)["SSHPublicKeys"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A user cannot hold the same SSH key twice: the material decides, so a new comment or the PEM
    form of a stored key is a duplicate, yet another user may hold it under its own id.
    """
    iam = ctx.client("iam")
    public = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    openssh = public.public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode()
    pem = public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    digest = hashlib.md5(base64.b64decode(openssh.split()[1])).hexdigest()
    fingerprint = ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))

    first = _make_user(ctx, iam, "sim2real-behav-sshdup-a-")
    second = _make_user(ctx, iam, "sim2real-behav-sshdup-b-")

    stored = iam.upload_ssh_public_key(UserName=first, SSHPublicKeyBody=f"{openssh} laptop")
    stored = stored["SSHPublicKey"]
    assert stored["Fingerprint"] == fingerprint, (
        f"fingerprint {stored['Fingerprint']!r}, expected the MD5 of the key blob {fingerprint!r}"
    )
    first_id = _shaped_id(stored)

    got = _refusal(lambda: iam.upload_ssh_public_key(
        UserName=first, SSHPublicKeyBody=f"{openssh} workstation"))
    assert got == _DUPLICATE, f"same key with a new comment: {got!r}, expected {_DUPLICATE!r}"
    got = _refusal(lambda: iam.upload_ssh_public_key(UserName=first, SSHPublicKeyBody=pem))
    assert got == _DUPLICATE, f"PEM form of the stored key: {got!r}, expected {_DUPLICATE!r}"
    assert _key_ids(iam, first) == [first_id], (
        f"after two refused duplicates the user lists {_key_ids(iam, first)!r}, expected one key"
    )

    other = iam.upload_ssh_public_key(UserName=second, SSHPublicKeyBody=pem)["SSHPublicKey"]
    other_id = _shaped_id(other)
    assert other["Fingerprint"] == fingerprint, (
        f"second user's fingerprint {other['Fingerprint']!r}, expected {fingerprint!r}"
    )
    assert other_id != first_id, "the second user's copy reused the first user's key id"
    assert _key_ids(iam, second) == [other_id], (
        f"second user lists {_key_ids(iam, second)!r}, expected only its own copy"
    )

    iam.delete_ssh_public_key(UserName=first, SSHPublicKeyId=first_id)
    renewed = iam.upload_ssh_public_key(UserName=first, SSHPublicKeyBody=f"{openssh} workstation")
    renewed = renewed["SSHPublicKey"]
    renewed_id = _shaped_id(renewed)
    assert renewed["Fingerprint"] == fingerprint and renewed_id != first_id, (
        f"re-upload after delete gave {renewed!r}, expected a new id with fingerprint {fingerprint!r}"
    )
    assert _key_ids(iam, first) == [renewed_id], (
        f"first user lists {_key_ids(iam, first)!r} after the re-upload, expected only the new key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
