"""create-key-pair-private-key-returned-once-public-key-reimports."""

from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization

from behavioral_harness import tags

CHECK = "create-key-pair-private-key-returned-once-public-key-reimports"
GROUP = "key-pairs"
SERVICES = ["ec2"]


def _refusal(call):
    """Return (code, message) of the ClientError ``call`` raises; a success is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _colon_hex(digest: bytes) -> str:
    return ":".join(f"{b:02x}" for b in digest)


def _listed(ec2, name):
    """The key pairs DescribeKeyPairs lists under ``name`` (a filter, so absence is an empty list)."""
    return ec2.describe_key_pairs(
        Filters=[{"Name": "key-name", "Values": [name]}], IncludePublicKey=True
    )["KeyPairs"]


def _wait_listed(ec2, name, key_pair_id, *, budget_s=60.0):
    """Poll until the key pair with ``key_pair_id`` is listed under ``name``."""
    deadline = time.monotonic() + budget_s
    while True:
        rows = _listed(ec2, name)
        if any(r.get("KeyPairId") == key_pair_id for r in rows):
            return next(r for r in rows if r["KeyPairId"] == key_pair_id)
        if time.monotonic() > deadline:
            raise AssertionError(f"key pair never listed under its name; last listing {rows!r}")
        time.sleep(2)


def _wait_unlisted(ec2, name, *, budget_s=60.0):
    deadline = time.monotonic() + budget_s
    while True:
        rows = _listed(ec2, name)
        if not rows:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted key pair still listed: {rows!r}")
        time.sleep(2)


def _delete_key(ec2, name):
    """DeleteKeyPair by name; AWS answers success for a name that no longer exists."""
    ec2.delete_key_pair(KeyName=name)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """CreateKeyPair hands back the only copy of the RSA private key: describe serves the matching
    public key and SHA-1 fingerprint but no key material, a repeat create is refused, and after a
    delete that public key imports under the same name with an MD5 fingerprint.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/verify-keys.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateKeyPair.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-once-key-")
    tag_spec = [{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": CHECK}]}]

    created = ec2.create_key_pair(
        KeyName=name, KeyType="rsa", KeyFormat="pem", TagSpecifications=tag_spec
    )
    ctx.on_cleanup(lambda n=name: _delete_key(ec2, n))
    first_id = created["KeyPairId"]
    assert re.fullmatch(r"key-[0-9a-f]{17}", first_id), f"KeyPairId has an unexpected form: {first_id!r}"
    assert created["KeyName"] == name, f"CreateKeyPair echoed KeyName {created['KeyName']!r}, sent {name!r}"

    private_key = serialization.load_pem_private_key(created["KeyMaterial"].encode(), password=None)
    pkcs8_der = private_key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    expected_sha1 = _colon_hex(hashlib.sha1(pkcs8_der).digest())
    assert created["KeyFingerprint"] == expected_sha1, (
        f"created RSA fingerprint {created['KeyFingerprint']!r} is not the SHA-1 of the returned "
        f"private key's PKCS#8 DER {expected_sha1!r}"
    )
    public_key = private_key.public_key()
    openssh_blob = public_key.public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).split()[1].decode()

    described = _wait_listed(ec2, name, first_id)
    assert "KeyMaterial" not in described, (
        f"DescribeKeyPairs returned key material for a created key pair: keys {sorted(described)!r}"
    )
    assert described["KeyFingerprint"] == expected_sha1, (
        f"described fingerprint {described['KeyFingerprint']!r}, created {expected_sha1!r}"
    )
    described_public = described.get("PublicKey", "").split()
    assert described_public[:1] == ["ssh-rsa"], f"described PublicKey is not ssh-rsa: {described_public[:1]!r}"
    assert described_public[1] == openssh_blob, (
        "described PublicKey does not match the public half of the private key CreateKeyPair returned"
    )

    code, message = _refusal(
        lambda: ec2.create_key_pair(KeyName=name, KeyType="rsa", TagSpecifications=tag_spec)
    )
    assert (code, message) == (
        "InvalidKeyPair.Duplicate",
        "The keypair already exists",
    ), f"repeat CreateKeyPair answered {(code, message)!r}"
    after_repeat = _listed(ec2, name)
    assert [r["KeyPairId"] for r in after_repeat] == [first_id], (
        f"the refused repeat changed what is listed under the name: {after_repeat!r}"
    )
    assert after_repeat[0]["KeyFingerprint"] == expected_sha1, (
        f"the refused repeat changed the fingerprint to {after_repeat[0]['KeyFingerprint']!r}"
    )

    ec2.delete_key_pair(KeyName=name)
    _wait_unlisted(ec2, name)

    imported = ec2.import_key_pair(
        KeyName=name,
        PublicKeyMaterial=f"ssh-rsa {openssh_blob}".encode(),
        TagSpecifications=tag_spec,
    )
    second_id = imported["KeyPairId"]
    assert re.fullmatch(r"key-[0-9a-f]{17}", second_id), f"imported KeyPairId has an unexpected form: {second_id!r}"
    assert second_id != first_id, "the import reused the deleted key pair's KeyPairId"
    spki_der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    expected_md5 = _colon_hex(hashlib.md5(spki_der).digest())
    assert imported["KeyFingerprint"] == expected_md5, (
        f"imported RSA fingerprint {imported['KeyFingerprint']!r} is not the MD5 of the public key "
        f"DER {expected_md5!r}"
    )
    reread = _wait_listed(ec2, name, second_id)
    assert "KeyMaterial" not in reread, f"an imported key pair listed key material: keys {sorted(reread)!r}"
    assert reread["KeyFingerprint"] == expected_md5, (
        f"described imported fingerprint {reread['KeyFingerprint']!r}, expected {expected_md5!r}"
    )
    assert reread.get("PublicKey", "").split()[1:2] == [openssh_blob], (
        "the imported key pair does not serve the public key it was imported with"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
