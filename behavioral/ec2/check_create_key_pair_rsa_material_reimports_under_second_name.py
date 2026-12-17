"""create-key-pair-rsa-material-reimports-under-second-name."""
from __future__ import annotations

import base64
import hashlib
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization

from behavioral_harness import tags

CHECK = "create-key-pair-rsa-material-reimports-under-second-name"
GROUP = "key-pairs"
SERVICES = ["ec2"]


def _colon_hex(digest: bytes) -> str:
    return ":".join(f"{b:02x}" for b in digest)


def _drop(ec2, name):
    """Delete a key pair by name; a pair already gone is fine."""
    def go():
        try:
            ec2.delete_key_pair(KeyName=name)
        except ClientError as err:
            if err.response["Error"]["Code"] != "InvalidKeyPair.NotFound":
                raise
    return go


def _described(ec2, name, budget_s=60.0):
    """The one DescribeKeyPairs entry for ``name`` with its public key, polled until visible."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            pairs = ec2.describe_key_pairs(KeyNames=[name], IncludePublicKey=True)["KeyPairs"]
        except ClientError as err:
            if err.response["Error"]["Code"] != "InvalidKeyPair.NotFound":
                raise
            pairs = []
        if pairs:
            assert len(pairs) == 1, f"DescribeKeyPairs for one name returned {len(pairs)} pairs"
            return pairs[0]
        if time.monotonic() > stop:
            raise AssertionError(f"key pair {name!r} never became visible to DescribeKeyPairs")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The KeyMaterial of an RSA CreateKeyPair is a private key whose public half ImportKeyPair
    accepts under a second name; that pair's fingerprint is the MD5 of the public key's DER.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/verify-keys.html
    """
    ec2 = ctx.client("ec2")
    marks = [{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": CHECK}]}]
    made_name = ctx.unique_name("sim2real-kp-made-")
    again_name = ctx.unique_name("sim2real-kp-again-")

    made = ec2.create_key_pair(
        KeyName=made_name, KeyType="rsa", KeyFormat="pem", TagSpecifications=marks
    )
    ctx.on_cleanup(_drop(ec2, made_name))
    assert made["KeyName"] == made_name, f"CreateKeyPair answered KeyName {made['KeyName']!r}"
    assert made["KeyPairId"].startswith("key-"), f"KeyPairId came back as {made['KeyPairId']!r}"

    private = serialization.load_pem_private_key(made["KeyMaterial"].encode(), password=None)
    assert private.key_size == 2048, f"the returned RSA key has {private.key_size} bits, not 2048"
    pkcs8 = private.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    want_made = _colon_hex(hashlib.sha1(pkcs8).digest())
    assert made["KeyFingerprint"] == want_made, (
        f"created KeyFingerprint {made['KeyFingerprint']!r}; SHA-1 of the key's PKCS#8 DER is "
        f"{want_made!r}"
    )

    public = private.public_key()
    openssh = public.public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    spki = public.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )

    again = ec2.import_key_pair(
        KeyName=again_name, PublicKeyMaterial=openssh, TagSpecifications=marks
    )
    ctx.on_cleanup(_drop(ec2, again_name))
    assert again["KeyName"] == again_name, f"ImportKeyPair answered KeyName {again['KeyName']!r}"
    assert again["KeyPairId"] != made["KeyPairId"], (
        "importing the same public key under a second name reused the first pair's KeyPairId"
    )
    want_again = _colon_hex(hashlib.md5(spki).digest())
    assert again["KeyFingerprint"] == want_again, (
        f"imported KeyFingerprint {again['KeyFingerprint']!r}; MD5 of the public key DER is "
        f"{want_again!r}"
    )

    blob = openssh.split()[1].decode()
    for name, fingerprint in ((made_name, want_made), (again_name, want_again)):
        pair = _described(ec2, name)
        assert pair["KeyFingerprint"] == fingerprint, (
            f"DescribeKeyPairs reports {name!r} with fingerprint {pair['KeyFingerprint']!r}, "
            f"expected {fingerprint!r}"
        )
        assert "KeyMaterial" not in pair, "DescribeKeyPairs handed back private key material"
        parts = pair["PublicKey"].split()
        assert parts[:2] == ["ssh-rsa", blob], (
            f"DescribeKeyPairs PublicKey for {name!r} starts {parts[:1]!r} and its key blob "
            f"{'matches' if parts[1:2] == [blob] else 'differs from'} the KeyMaterial's public half"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
