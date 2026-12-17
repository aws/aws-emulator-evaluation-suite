"""key-pair-private-material-is-returned-only-by-its-create."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization

from behavioral_harness import tags

CHECK = "key-pair-private-material-is-returned-only-by-its-create"
GROUP = "keypair"
SERVICES = ["ec2"]

_KEY_ID = re.compile(r"key-[0-9a-f]{17}")


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered keys {sorted(answer)!r}")


def _openssh_public(pem: str) -> str:
    """The OpenSSH public key line derived from a PEM private key."""
    private = serialization.load_pem_private_key(pem.encode(), password=None)
    return private.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode()


def _create(ctx, ec2, name):
    created = ec2.create_key_pair(
        KeyName=name,
        KeyType="rsa",
        TagSpecifications=[{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": name}]}],
    )
    key_id = created["KeyPairId"]
    ctx.on_cleanup(lambda kid=key_id: ec2.delete_key_pair(KeyPairId=kid))
    assert _KEY_ID.fullmatch(key_id), f"KeyPairId has an unexpected form: {key_id!r}"
    assert created["KeyName"] == name, f"KeyName came back as {created['KeyName']!r}, sent {name!r}"
    return created


def _described(ec2, name, *, budget_s=60.0):
    """The DescribeKeyPairs entry for ``name`` with its public key, polled until it is listed."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            pairs = ec2.describe_key_pairs(KeyNames=[name], IncludePublicKey=True)["KeyPairs"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidKeyPair.NotFound":
                raise
            pairs = []
        if pairs:
            return pairs
        if time.monotonic() > deadline:
            raise AssertionError(f"key pair {name!r} was not listed within {budget_s}s")
        time.sleep(2.0)


def _absent(ec2, name, *, budget_s=60.0):
    """Poll DescribeKeyPairs until ``name`` is refused as not found; return that refusal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ec2.describe_key_pairs(KeyNames=[name])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidKeyPair.NotFound":
                return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"key pair {name!r} was still listed {budget_s}s after its delete")
        time.sleep(2.0)


def _public_body(line: str) -> str:
    """The key type and base64 body of an OpenSSH public key line, without its comment."""
    return " ".join(line.split()[:2])


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Only CreateKeyPair carries a key pair's private key: reads give its public half alone, a repeat
    create under the name is refused with InvalidKeyPair.Duplicate, and recreating after a delete mints new keys.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-kponce-")

    first = _create(ctx, ec2, name)
    first_public = _openssh_public(first["KeyMaterial"])

    pairs = _described(ec2, name)
    assert len(pairs) == 1, f"one key pair named {name!r} was expected, got {len(pairs)}"
    entry = pairs[0]
    assert "KeyMaterial" not in entry, "DescribeKeyPairs returned private key material for an existing key pair"
    assert entry["KeyPairId"] == first["KeyPairId"], "DescribeKeyPairs named a different KeyPairId than the create"
    assert _public_body(entry["PublicKey"]) == _public_body(first_public), (
        f"the listed public key {entry['PublicKey'][:40]!r}... is not the half of the returned private key "
        f"{first_public[:40]!r}..."
    )

    code, message = _refusal(lambda: ec2.create_key_pair(KeyName=name, KeyType="rsa"))
    assert (code, message) == ("InvalidKeyPair.Duplicate", "The keypair already exists"), (
        f"a second create under the same name answered {code!r} {message!r}"
    )
    still = _described(ec2, name)
    assert [p["KeyPairId"] for p in still] == [first["KeyPairId"]], (
        "the refused create changed which key pair holds the name"
    )

    ec2.delete_key_pair(KeyPairId=first["KeyPairId"])
    gone = _absent(ec2, name)
    assert gone == ("InvalidKeyPair.NotFound", f"The key pair '{name}' does not exist"), (
        f"reading the deleted key pair answered {gone!r}"
    )

    second = _create(ctx, ec2, name)
    second_public = _openssh_public(second["KeyMaterial"])
    assert second["KeyPairId"] != first["KeyPairId"], "the recreated key pair reused the deleted KeyPairId"
    assert _public_body(second_public) != _public_body(first_public), (
        "the recreated key pair returned the same key as the deleted one"
    )
    assert second["KeyFingerprint"] != first["KeyFingerprint"], (
        f"the recreated key pair kept the old fingerprint {first['KeyFingerprint']!r}"
    )

    relisted = _described(ec2, name)
    assert [p["KeyPairId"] for p in relisted] == [second["KeyPairId"]], (
        "DescribeKeyPairs did not name the recreated key pair alone"
    )
    assert "KeyMaterial" not in relisted[0], "DescribeKeyPairs returned private key material for the recreated pair"
    assert _public_body(relisted[0]["PublicKey"]) == _public_body(second_public), (
        "the listed public key is not the half of the recreated private key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
