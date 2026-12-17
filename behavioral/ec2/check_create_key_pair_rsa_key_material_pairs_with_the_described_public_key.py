"""create-key-pair-rsa-key-material-pairs-with-the-described-public-key."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from behavioral_harness import tags

CHECK = "create-key-pair-rsa-key-material-pairs-with-the-described-public-key"
GROUP = "keypair"
SERVICES = ["ec2"]


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The KeyMaterial CreateKeyPair returns for an RSA pair is a 2048-bit private key whose public
    half is the PublicKey DescribeKeyPairs serves, and no later read hands the private key back.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateKeyPair.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-rsapub-")
    created = ec2.create_key_pair(
        KeyName=name, KeyType="rsa", KeyFormat="pem",
        TagSpecifications=[{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": name}]}],
    )
    key_pair_id = created["KeyPairId"]
    assert re.fullmatch(r"key-[0-9a-f]{17}", key_pair_id or ""), (
        f"CreateKeyPair returned a KeyPairId of {len(key_pair_id or '')} characters, not key- and 17 hex digits"
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_key_pair(KeyPairId=key_pair_id), "InvalidKeyPair.NotFound"))

    private_key = serialization.load_pem_private_key(created["KeyMaterial"].encode(), password=None)
    assert isinstance(private_key, rsa.RSAPrivateKey), (
        f"KeyMaterial of an rsa pair loaded as {type(private_key).__name__}"
    )
    assert private_key.key_size == 2048, f"the RSA private key is {private_key.key_size} bits, expected 2048"

    deadline = time.monotonic() + 60
    while True:
        try:
            described = ec2.describe_key_pairs(KeyPairIds=[key_pair_id], IncludePublicKey=True)["KeyPairs"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidKeyPair.NotFound" or time.monotonic() > deadline:
                raise
        time.sleep(2)
    assert len(described) == 1, f"expected one key pair for its id, got {len(described)}"
    entry = described[0]
    assert "KeyMaterial" not in entry, "DescribeKeyPairs returned the private KeyMaterial again"
    algorithm = entry["PublicKey"].split()[0]
    assert algorithm == "ssh-rsa", f"the described PublicKey is of type {algorithm!r}, expected 'ssh-rsa'"

    public_key = serialization.load_ssh_public_key(" ".join(entry["PublicKey"].split()[:2]).encode())
    assert public_key.public_numbers() == private_key.public_key().public_numbers(), (
        "the described PublicKey is not the public half of the returned KeyMaterial: modulus or "
        "exponent differ"
    )

    # A signature made with the returned private key verifies under the described public key.
    payload = f"{name}:{key_pair_id}".encode()
    signature = private_key.sign(payload, padding.PKCS1v15(), hashes.SHA256())
    public_key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())

    plain = ec2.describe_key_pairs(KeyPairIds=[key_pair_id])["KeyPairs"][0]
    assert "PublicKey" not in plain, (
        f"DescribeKeyPairs without IncludePublicKey still returned PublicKey {plain.get('PublicKey')!r}"
    )
    assert plain.get("KeyType") == "rsa", f"DescribeKeyPairs reports KeyType {plain.get('KeyType')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
