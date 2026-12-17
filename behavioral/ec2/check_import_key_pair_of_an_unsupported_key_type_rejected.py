"""import-key-pair-of-an-unsupported-key-type-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519

from behavioral_harness import tags

CHECK = 'import-key-pair-of-an-unsupported-key-type-rejected'
GROUP = 'key-pairs'
SERVICES = ['ec2']


def _teardown(undo, *not_found):
    """A cleanup that raises unless ``undo`` succeeds or answers one of ``not_found``."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {got!r}")


def _openssh(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.OpenSSH,
                                   serialization.PublicFormat.OpenSSH)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ImportKeyPair accepts only RSA and ED25519: a well-formed OpenSSH DSA or ECDSA public key is
    refused with InvalidKey.Format and creates nothing, while an ED25519 key imports under the name.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/create-key-pairs.html
    """
    ec2 = ctx.client("ec2")
    key_name = ctx.unique_name("sim2real-kptype-")
    tagging = [{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": key_name}]}]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_key_pair(KeyName=key_name),
                             "InvalidKeyPair.NotFound"))

    unsupported = {
        "ssh-dss": _openssh(dsa.generate_private_key(key_size=1024).public_key()),
        "ecdsa-sha2-nistp256": _openssh(ec.generate_private_key(ec.SECP256R1()).public_key()),
    }
    for prefix, material in unsupported.items():
        assert material.startswith(prefix.encode() + b" "), f"built {material[:30]!r}"
        code, message = _refusal(lambda m=material: ec2.import_key_pair(
            KeyName=key_name, PublicKeyMaterial=m, TagSpecifications=tagging))
        assert (code, message) == (
            "InvalidKey.Format", "Key is not in valid OpenSSH public key format"
        ), f"importing a {prefix} key answered {code!r}: {message!r}"
        code, message = _refusal(lambda: ec2.describe_key_pairs(KeyNames=[key_name]))
        assert (code, message) == (
            "InvalidKeyPair.NotFound", f"The key pair '{key_name}' does not exist"
        ), f"after the refused {prefix} import DescribeKeyPairs answered {code!r}: {message!r}"

    good = _openssh(ed25519.Ed25519PrivateKey.generate().public_key())
    made = ec2.import_key_pair(KeyName=key_name, PublicKeyMaterial=good,
                               TagSpecifications=tagging)
    assert made["KeyName"] == key_name, f"ImportKeyPair named the key {made['KeyName']!r}"
    assert re.fullmatch(r"key-[0-9a-f]{17}", made["KeyPairId"]), f"key id {made['KeyPairId']!r}"
    read = ec2.describe_key_pairs(KeyNames=[key_name], IncludePublicKey=True)["KeyPairs"]
    assert [(k["KeyType"], k["KeyPairId"]) for k in read] == [("ed25519", made["KeyPairId"])], (
        f"DescribeKeyPairs read back {[(k.get('KeyType'), k.get('KeyPairId')) for k in read]!r}"
    )
    assert read[0]["PublicKey"].split()[:2] == good.decode().split()[:2], (
        "the stored public key differs from the imported ED25519 key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
