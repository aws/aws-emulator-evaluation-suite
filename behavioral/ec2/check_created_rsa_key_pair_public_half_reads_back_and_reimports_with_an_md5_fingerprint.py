"""created-rsa-key-pair-public-half-reads-back-and-reimports-with-an-md5-fingerprint."""
from __future__ import annotations

import hashlib
import re

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "created-rsa-key-pair-public-half-reads-back-and-reimports-with-an-md5-fingerprint"
GROUP = "key-pairs"
SERVICES = ["ec2"]

_KEY_ID = re.compile(r"key-[0-9a-f]{17}")


def _colon_hex(digest: bytes) -> str:
    return ":".join(f"{b:02x}" for b in digest)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _tagged(resource_type: str, value: str) -> list[dict]:
    return [{"ResourceType": resource_type, "Tags": [{"Key": "sim2real", "Value": value}]}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A created RSA pair's SHA-1 fingerprint, stored public key and private material agree, and
    re-importing that public key yields the RFC 4716 MD5 fingerprint under a new key pair id.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/verify-keys.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ImportKeyPair.html
    """
    ec2 = ctx.client("ec2")
    created_name = ctx.unique_name("sim2real-kp-made-")
    imported_name = ctx.unique_name("sim2real-kp-back-")

    made = ec2.create_key_pair(
        KeyName=created_name, KeyType="rsa", KeyFormat="pem",
        TagSpecifications=_tagged("key-pair", CHECK),
    )
    made_id = made["KeyPairId"]
    ctx.on_cleanup(_teardown(lambda kid=made_id: ec2.delete_key_pair(KeyPairId=kid),
                             "InvalidKeyPair.NotFound"))
    assert _KEY_ID.fullmatch(made_id), f"KeyPairId {made_id!r} is not key- plus 17 hex digits"
    assert made["KeyName"] == created_name, f"KeyName came back {made['KeyName']!r}"

    private = serialization.load_pem_private_key(made["KeyMaterial"].encode(), password=None)
    assert isinstance(private, rsa.RSAPrivateKey), f"KeyMaterial holds a {type(private).__name__}"
    assert private.key_size == 2048, f"created RSA key is {private.key_size} bits, expected 2048"
    pkcs8 = private.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    sha1_print = _colon_hex(hashlib.sha1(pkcs8).digest())
    assert made["KeyFingerprint"] == sha1_print, (
        f"created fingerprint {made['KeyFingerprint']!r} is not SHA-1 of the PKCS#8 DER private "
        f"key {sha1_print!r}"
    )

    described = ec2.describe_key_pairs(KeyPairIds=[made_id], IncludePublicKey=True)["KeyPairs"]
    assert len(described) == 1, f"describe by id returned {len(described)} key pairs"
    stored = described[0]
    assert stored["KeyType"] == "rsa", f"stored KeyType is {stored.get('KeyType')!r}"
    assert stored["KeyFingerprint"] == sha1_print, (
        f"described fingerprint {stored['KeyFingerprint']!r} differs from {sha1_print!r}"
    )
    stored_pub = serialization.load_ssh_public_key(stored["PublicKey"].strip().encode())
    assert isinstance(stored_pub, rsa.RSAPublicKey), f"PublicKey is a {type(stored_pub).__name__}"
    assert stored_pub.public_numbers() == private.public_key().public_numbers(), (
        "the stored public key is not the public half of the returned private key"
    )

    openssh = private.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    back = ec2.import_key_pair(
        KeyName=imported_name, PublicKeyMaterial=openssh,
        TagSpecifications=_tagged("key-pair", CHECK),
    )
    back_id = back["KeyPairId"]
    ctx.on_cleanup(_teardown(lambda kid=back_id: ec2.delete_key_pair(KeyPairId=kid),
                             "InvalidKeyPair.NotFound"))
    assert _KEY_ID.fullmatch(back_id), f"imported KeyPairId {back_id!r} has the wrong form"
    assert back_id != made_id, "the imported key pair reused the created key pair's id"
    spki = private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    md5_print = _colon_hex(hashlib.md5(spki).digest())
    assert back["KeyFingerprint"] == md5_print, (
        f"imported fingerprint {back['KeyFingerprint']!r} is not MD5 of the DER public key "
        f"{md5_print!r}"
    )
    assert md5_print != sha1_print, "the two fingerprint derivations coincided"

    reread = ec2.describe_key_pairs(KeyPairIds=[back_id], IncludePublicKey=True)["KeyPairs"]
    assert len(reread) == 1, f"describe of the imported pair returned {len(reread)} entries"
    assert reread[0]["KeyName"] == imported_name, f"imported pair reads as {reread[0]['KeyName']!r}"
    assert reread[0]["KeyFingerprint"] == md5_print, (
        f"imported pair reads back fingerprint {reread[0]['KeyFingerprint']!r}"
    )
    reread_pub = serialization.load_ssh_public_key(reread[0]["PublicKey"].strip().encode())
    assert reread_pub.public_numbers() == stored_pub.public_numbers(), (
        "the imported pair stores a different public key from the one sent"
    )

    ec2.delete_key_pair(KeyPairId=made_id)
    code, msg = _refusal(lambda: ec2.describe_key_pairs(KeyPairIds=[made_id]))
    assert code == "InvalidKeyPair.NotFound", f"describe of the deleted pair answered {code!r}"
    assert msg == f"The keyPairId '{made_id}' does not exist", (
        f"describe of the deleted pair answered message {msg!r}"
    )
    survivor = ec2.describe_key_pairs(KeyPairIds=[back_id])["KeyPairs"]
    assert [k["KeyPairId"] for k in survivor] == [back_id], (
        f"deleting the created pair changed the imported one: {survivor!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
