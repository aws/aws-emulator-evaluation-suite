"""create-key-pair-rsa-material-pairs-with-described-public-key."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-pair-rsa-material-pairs-with-described-public-key"
GROUP = "keypair"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _described(ec2, name: str, budget_s: float = 60.0) -> dict:
    """DescribeKeyPairs for ``name`` with its public key, polled until the new pair is listed."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            pairs = ec2.describe_key_pairs(KeyNames=[name], IncludePublicKey=True)["KeyPairs"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidKeyPair.NotFound":
                raise
            pairs = []
        if pairs:
            return pairs[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"key pair {name!r} not listed by DescribeKeyPairs within {budget_s:.0f}s")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateKeyPair's RSA KeyMaterial is a 2048-bit private key whose public half is the ssh-rsa key
    DescribeKeyPairs reports, so a signature it makes verifies under that key; the private material
    is returned only at creation.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateKeyPair.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/create-key-pairs.html
    """
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-kprsa-")
    created = ec2.create_key_pair(
        KeyName=name,
        KeyType="rsa",
        KeyFormat="pem",
        TagSpecifications=[{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": "1"}]}],
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_key_pair(KeyName=name), "InvalidKeyPair.NotFound"))
    assert re.fullmatch(r"key-[0-9a-f]{8,17}", created["KeyPairId"]), (
        f"CreateKeyPair must return a key- id, got {created['KeyPairId']!r}"
    )

    private_key = serialization.load_pem_private_key(created["KeyMaterial"].encode(), password=None)
    assert isinstance(private_key, rsa.RSAPrivateKey), (
        f"KeyMaterial must be an RSA private key, got {type(private_key).__name__}"
    )
    assert private_key.key_size == 2048, f"an RSA key pair must be 2048-bit, got {private_key.key_size}"

    described = _described(ec2, name)
    assert described["KeyPairId"] == created["KeyPairId"], (
        f"DescribeKeyPairs must report KeyPairId {created['KeyPairId']!r}, got {described.get('KeyPairId')!r}"
    )
    assert described.get("KeyType") == "rsa", f"DescribeKeyPairs KeyType must be 'rsa', got {described.get('KeyType')!r}"
    assert "KeyMaterial" not in described, "DescribeKeyPairs must not return the private key material"

    fields = described["PublicKey"].split()
    assert len(fields) >= 2 and fields[0] == "ssh-rsa", (
        f"DescribeKeyPairs PublicKey must be an OpenSSH ssh-rsa line, got algorithm {fields[:1]!r}"
    )
    own_public = private_key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode().split()
    assert fields[:2] == own_public[:2], (
        "the described public key must be the public half of KeyMaterial; "
        f"described blob has {len(base64.b64decode(fields[1]))} bytes, derived {len(base64.b64decode(own_public[1]))}"
    )

    message = f"signed by {name}".encode()
    signature = private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    described_key = serialization.load_ssh_public_key(described["PublicKey"].encode())
    described_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
