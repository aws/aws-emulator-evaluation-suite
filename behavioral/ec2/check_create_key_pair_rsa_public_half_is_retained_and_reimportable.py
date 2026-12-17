"""create-key-pair-rsa-public-half-is-retained-and-reimportable."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization

from behavioral_harness import tags

CHECK = "create-key-pair-rsa-public-half-is-retained-and-reimportable"
GROUP = "keypair"
SERVICES = ["ec2"]

_KEY_PAIR_ID = re.compile(r"key-[0-9a-f]{17}")


def _gone_ok(undo, *not_found):
    """Run ``undo``; a not-found answer means it is already gone, anything else raises."""

    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return runner


def _only_pair(ec2, name, include_public):
    """The single key pair named ``name``, polled until DescribeKeyPairs lists it."""
    deadline = time.monotonic() + 60
    while True:
        try:
            pairs = ec2.describe_key_pairs(KeyNames=[name], IncludePublicKey=include_public)["KeyPairs"]
            if pairs:
                assert len(pairs) == 1, f"{len(pairs)} key pairs answer to one name: {pairs!r}"
                return pairs[0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidKeyPair.NotFound":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"key pair {name!r} never appeared in DescribeKeyPairs")
        time.sleep(2)


def _openssh_blob(line):
    """The ``<type> <base64>`` head of an OpenSSH public key line, dropping any comment."""
    parts = line.split()
    assert len(parts) >= 2, f"not an OpenSSH public key line: {line!r}"
    return f"{parts[0]} {parts[1]}"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """EC2 keeps only the public half of an RSA key it creates: IncludePublicKey returns exactly
    the public key of the returned private key, no read returns the private key again, and that
    public key imports as a working key pair.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/describe-keys.html
    """
    ec2 = ctx.client("ec2")
    made = ctx.unique_name("sim2real-rsahalf-")
    again = ctx.unique_name("sim2real-rsahalf-imp-")
    tag = [{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": "rsa-public-half"}]}]

    created = ec2.create_key_pair(KeyName=made, KeyType="rsa", KeyFormat="pem", TagSpecifications=tag)
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_key_pair(KeyName=made), "InvalidKeyPair.NotFound"))
    assert created["KeyName"] == made, f"CreateKeyPair named the pair {created.get('KeyName')!r}"
    assert _KEY_PAIR_ID.fullmatch(created["KeyPairId"]), f"KeyPairId {created['KeyPairId']!r}"

    private_key = serialization.load_pem_private_key(created["KeyMaterial"].encode(), password=None)
    assert private_key.key_size == 2048, f"the returned RSA key is {private_key.key_size} bits"
    derived = private_key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode()

    plain = _only_pair(ec2, made, False)
    assert "PublicKey" not in plain, f"PublicKey returned without IncludePublicKey: {sorted(plain)!r}"
    assert "KeyMaterial" not in plain, f"DescribeKeyPairs returned key material: {sorted(plain)!r}"

    full = _only_pair(ec2, made, True)
    assert "KeyMaterial" not in full, f"DescribeKeyPairs returned key material: {sorted(full)!r}"
    assert full["KeyPairId"] == created["KeyPairId"], (
        f"DescribeKeyPairs KeyPairId {full['KeyPairId']!r} != created {created['KeyPairId']!r}"
    )
    assert full["KeyType"] == "rsa", f"KeyType {full.get('KeyType')!r}"
    retained = _openssh_blob(full["PublicKey"])
    assert retained == derived, (
        f"retained public key {retained[:60]!r}... is not the public half {derived[:60]!r}... "
        "of the returned private key"
    )

    imported = ec2.import_key_pair(
        KeyName=again, PublicKeyMaterial=full["PublicKey"].encode(), TagSpecifications=tag
    )
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_key_pair(KeyName=again), "InvalidKeyPair.NotFound"))
    assert _KEY_PAIR_ID.fullmatch(imported["KeyPairId"]), f"KeyPairId {imported['KeyPairId']!r}"
    assert imported["KeyPairId"] != created["KeyPairId"], "the import reused the created pair's id"

    reread = _only_pair(ec2, again, True)
    assert reread["KeyType"] == "rsa", f"imported KeyType {reread.get('KeyType')!r}"
    assert _openssh_blob(reread["PublicKey"]) == derived, (
        f"the imported pair holds {reread['PublicKey'][:60]!r}..., not the re-imported public key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
