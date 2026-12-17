"""create-key-pair-rsa-material-signs-for-the-retained-public-key."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from behavioral_harness import tags

CHECK = "create-key-pair-rsa-material-signs-for-the-retained-public-key"
GROUP = "keypair"
SERVICES = ["ec2"]


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success is an assertion failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_key(ec2, name):
    try:
        ec2.delete_key_pair(KeyName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidKeyPair.NotFound":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The KeyMaterial CreateKeyPair returns is a 2048-bit RSA private key whose signature verifies
    against the public key EC2 keeps; the private half is never served again, and a deleted pair is gone.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-kpsig-")

    made = ec2.create_key_pair(
        KeyName=name,
        KeyType="rsa",
        KeyFormat="pem",
        TagSpecifications=[{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )
    ctx.on_cleanup(lambda n=name: _drop_key(ec2, n))
    assert re.fullmatch(r"key-[0-9a-f]{17}", made["KeyPairId"]), (
        f"KeyPairId {made['KeyPairId']!r} is not of the form key-<17 hex>"
    )

    private_key = serialization.load_pem_private_key(made["KeyMaterial"].encode(), password=None)
    assert isinstance(private_key, rsa.RSAPrivateKey), (
        f"KeyMaterial parsed as {type(private_key).__name__}, expected an RSA private key"
    )
    assert private_key.key_size == 2048, f"KeyMaterial holds a {private_key.key_size}-bit key, expected 2048"

    payload = f"signed by {name}".encode()
    signature = private_key.sign(payload, padding.PKCS1v15(), hashes.SHA256())

    listed = ec2.describe_key_pairs(KeyNames=[name], IncludePublicKey=True)["KeyPairs"]
    assert [k["KeyPairId"] for k in listed] == [made["KeyPairId"]], (
        f"DescribeKeyPairs for {name!r} returned ids {[k.get('KeyPairId') for k in listed]!r}"
    )
    entry = listed[0]
    assert "KeyMaterial" not in entry, "DescribeKeyPairs served the private KeyMaterial a second time"
    assert entry["KeyType"] == "rsa", f"DescribeKeyPairs reports KeyType {entry.get('KeyType')!r}"
    assert entry["KeyFingerprint"] == made["KeyFingerprint"], (
        f"fingerprint at the read {entry['KeyFingerprint']!r} differs from the create's {made['KeyFingerprint']!r}"
    )

    fields = entry["PublicKey"].split()
    assert fields[0] == "ssh-rsa", f"PublicKey algorithm is {fields[0]!r}, expected 'ssh-rsa'"
    retained = serialization.load_ssh_public_key(" ".join(fields[:2]).encode())
    assert isinstance(retained, rsa.RSAPublicKey), (
        f"PublicKey parsed as {type(retained).__name__}, expected an RSA public key"
    )
    assert retained.public_numbers() == private_key.public_key().public_numbers(), (
        "the retained PublicKey is not the public half of the returned KeyMaterial"
    )
    retained.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())

    ec2.delete_key_pair(KeyName=name)
    code, message = _refusal(lambda: ec2.describe_key_pairs(KeyNames=[name]))
    assert (code, message) == ("InvalidKeyPair.NotFound", f"The key pair '{name}' does not exist"), (
        f"reading the deleted key pair answered {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
