"""create-key-pair-default-rsa-is-2048-bit-and-matches-stored-public-key."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

from behavioral_harness import tags

CHECK = "create-key-pair-default-rsa-is-2048-bit-and-matches-stored-public-key"
GROUP = "key-material"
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


def _load_private(material: str):
    """Parse the returned private key, PKCS#1 PEM or OpenSSH, without a passphrase."""
    data = material.encode("ascii")
    if b"OPENSSH PRIVATE KEY" in data:
        return serialization.load_ssh_private_key(data, password=None)
    return serialization.load_pem_private_key(data, password=None)


def _openssh_public(private_key) -> str:
    """The 'type base64' OpenSSH line for the public half of ``private_key``."""
    return private_key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode("ascii")


def _described(ec2, name: str, budget_s: float = 60.0) -> dict:
    """DescribeKeyPairs for ``name`` with its public key, polled while the new pair propagates."""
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
            raise AssertionError(f"key pair {name!r} never became visible to DescribeKeyPairs")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateKeyPair with no KeyType returns a usable 2048-bit RSA key, KeyType ed25519 an Ed25519
    key, and the public key EC2 keeps for each is exactly the public half of the returned key.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateKeyPair.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/create-key-pairs.html
    """
    ec2 = ctx.client("ec2")
    tag_spec = [{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": CHECK}]}]

    rsa_name = ctx.unique_name("sim2real-kp-rsa-")
    made_rsa = ec2.create_key_pair(KeyName=rsa_name, TagSpecifications=tag_spec)
    ctx.on_cleanup(_teardown(lambda n=rsa_name: ec2.delete_key_pair(KeyName=n),
                             "InvalidKeyPair.NotFound"))

    ed_name = ctx.unique_name("sim2real-kp-ed-")
    made_ed = ec2.create_key_pair(KeyName=ed_name, KeyType="ed25519", TagSpecifications=tag_spec)
    ctx.on_cleanup(_teardown(lambda n=ed_name: ec2.delete_key_pair(KeyName=n),
                             "InvalidKeyPair.NotFound"))

    rsa_key = _load_private(made_rsa["KeyMaterial"])
    assert isinstance(rsa_key, rsa.RSAPrivateKey), (
        f"a key pair created with no KeyType parsed as {type(rsa_key).__name__}, expected RSA"
    )
    assert rsa_key.key_size == 2048, f"the RSA modulus is {rsa_key.key_size} bits, expected 2048"
    # The key must actually sign: a signature made with it verifies under its public half.
    sig = rsa_key.sign(CHECK.encode(), padding.PKCS1v15(), hashes.SHA256())
    rsa_key.public_key().verify(sig, CHECK.encode(), padding.PKCS1v15(), hashes.SHA256())

    ed_key = _load_private(made_ed["KeyMaterial"])
    assert isinstance(ed_key, ed25519.Ed25519PrivateKey), (
        f"a key pair created with KeyType ed25519 parsed as {type(ed_key).__name__}"
    )
    ed_sig = ed_key.sign(CHECK.encode())
    ed_key.public_key().verify(ed_sig, CHECK.encode())

    for name, key, want_type in ((rsa_name, rsa_key, "rsa"), (ed_name, ed_key, "ed25519")):
        pair = _described(ec2, name)
        assert pair["KeyType"] == want_type, (
            f"DescribeKeyPairs reports KeyType {pair['KeyType']!r} for {name!r}, expected {want_type!r}"
        )
        stored = " ".join(pair["PublicKey"].split()[:2])
        assert stored == _openssh_public(key), (
            f"the stored public key of {name!r} is {stored[:40]!r}..., which is not the public half "
            f"of the private key CreateKeyPair returned"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
