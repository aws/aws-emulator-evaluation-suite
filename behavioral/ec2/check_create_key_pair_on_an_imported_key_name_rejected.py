"""create-key-pair-on-an-imported-key-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from behavioral_harness import tags

CHECK = "create-key-pair-on-an-imported-key-name-rejected"
GROUP = "error-semantics"
SERVICES = ["ec2"]

_KEY_PAIR_ID = re.compile(r"key-[0-9a-f]{17}")
_TAGS = [{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": "imported-name-clash"}]}]


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _delete_pair(ec2, name):
    def undo() -> None:
        try:
            ec2.delete_key_pair(KeyName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidKeyPair.NotFound":
                raise

    return undo


def _pair(ec2, name):
    """The one key pair named ``name``, polled until it lists."""
    deadline = time.monotonic() + 60
    while True:
        try:
            pairs = ec2.describe_key_pairs(KeyNames=[name])["KeyPairs"]
            if pairs:
                assert len(pairs) == 1, f"{len(pairs)} key pairs carry one name: {pairs!r}"
                return pairs[0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidKeyPair.NotFound":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"key pair {name!r} never listed")
        time.sleep(2)


def _absent(ec2, name):
    """Poll until DescribeKeyPairs answers InvalidKeyPair.NotFound for ``name``."""
    deadline = time.monotonic() + 60
    while True:
        try:
            ec2.describe_key_pairs(KeyNames=[name])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidKeyPair.NotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"key pair {name!r} still lists after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Imported and EC2-created key pairs share one name space: CreateKeyPair on an imported pair's
    name fails InvalidKeyPair.Duplicate and leaves the imported key in place, and succeeds once the
    imported pair is deleted.
    """
    ec2 = ctx.client("ec2")
    taken = ctx.unique_name("sim2real-kpclash-")
    fresh = ctx.unique_name("sim2real-kpclash-ok-")

    public = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    imported = ec2.import_key_pair(KeyName=taken, PublicKeyMaterial=public, TagSpecifications=_TAGS)
    ctx.on_cleanup(_delete_pair(ec2, taken))
    assert _KEY_PAIR_ID.fullmatch(imported["KeyPairId"]), f"KeyPairId {imported['KeyPairId']!r}"
    before = _pair(ec2, taken)

    control = ec2.create_key_pair(KeyName=fresh, TagSpecifications=_TAGS)
    ctx.on_cleanup(_delete_pair(ec2, fresh))
    assert control["KeyName"] == fresh, f"the control pair is named {control.get('KeyName')!r}"

    got = _refusal(lambda: ec2.create_key_pair(KeyName=taken, TagSpecifications=_TAGS))
    code, message = got
    assert code == "InvalidKeyPair.Duplicate", f"CreateKeyPair on the imported name answered {got!r}"
    assert message == "The keypair already exists", f"the duplicate refusal reads {message!r}"

    after = _pair(ec2, taken)
    kept = {k: after.get(k) for k in ("KeyPairId", "KeyFingerprint", "KeyType")}
    orig = {k: before.get(k) for k in ("KeyPairId", "KeyFingerprint", "KeyType")}
    assert kept == orig, f"the refused create changed the imported pair: {orig!r} -> {kept!r}"
    assert orig["KeyType"] == "ed25519", f"the imported pair reads KeyType {orig['KeyType']!r}"

    ec2.delete_key_pair(KeyName=taken)
    _absent(ec2, taken)
    reborn = ec2.create_key_pair(KeyName=taken, TagSpecifications=_TAGS)
    assert reborn["KeyName"] == taken, f"the freed name came back as {reborn.get('KeyName')!r}"
    assert reborn["KeyPairId"] != imported["KeyPairId"], "the new pair reused the deleted pair's id"
    assert reborn["KeyMaterial"].strip(), "a key pair EC2 creates returns its private key"
    now = _pair(ec2, taken)
    assert now["KeyPairId"] == reborn["KeyPairId"], (
        f"the name now lists {now['KeyPairId']!r}, not the pair just created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
