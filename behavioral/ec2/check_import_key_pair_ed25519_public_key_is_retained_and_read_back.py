"""import-key-pair-ed25519-public-key-is-retained-and-read-back."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from behavioral_harness import tags

CHECK = "import-key-pair-ed25519-public-key-is-retained-and-read-back"
GROUP = "key-pairs"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """(code, message) of the ClientError ``call()`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


def _described(ec2, key_pair_id, *, budget_s=60.0):
    """The key pair's DescribeKeyPairs entry with its public key, once it is listed."""
    deadline = time.monotonic() + budget_s
    while True:
        rows = ec2.describe_key_pairs(
            Filters=[{"Name": "key-pair-id", "Values": [key_pair_id]}], IncludePublicKey=True
        )["KeyPairs"]
        if rows:
            return rows
        if time.monotonic() > deadline:
            raise AssertionError(f"the imported key pair was not listed within {budget_s} s")
        time.sleep(2)


def _described_or_none(ec2, key_pair_id):
    """The pair's rows when a read by id still answers them; None once the id is refused."""
    try:
        return ec2.describe_key_pairs(KeyPairIds=[key_pair_id])["KeyPairs"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidKeyPair.NotFound":
            return None
        raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An imported ED25519 public key is kept: DescribeKeyPairs returns the same key, typed ed25519,
    under the SHA-256 fingerprint of its key blob, until the pair is deleted.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ImportKeyPair.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-import-ed25519-")
    private = Ed25519PrivateKey.generate()
    openssh = private.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    key_type, blob_b64 = openssh.decode().split(" ")
    blob = base64.b64decode(blob_b64)
    fingerprint = base64.b64encode(hashlib.sha256(blob).digest()).decode()

    imported = ec2.import_key_pair(
        KeyName=name,
        PublicKeyMaterial=openssh,
        TagSpecifications=[
            {"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )
    key_pair_id = imported["KeyPairId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_key_pair(KeyPairId=key_pair_id), "InvalidKeyPair.NotFound"
    ))
    assert re.fullmatch(r"key-[0-9a-f]{17}", key_pair_id), (
        f"ImportKeyPair returned an id of length {len(key_pair_id)} not shaped key-<17 hex>"
    )
    assert imported["KeyFingerprint"] == fingerprint, (
        f"ImportKeyPair answered fingerprint {imported['KeyFingerprint']!r}, expected the base64 "
        f"SHA-256 of the key blob {fingerprint!r}"
    )

    rows = _described(ec2, key_pair_id)
    assert len(rows) == 1, f"DescribeKeyPairs listed {len(rows)} pairs under one id"
    row = rows[0]
    assert (row["KeyName"], row["KeyType"], row["KeyFingerprint"]) == (name, "ed25519", fingerprint), (
        f"the pair reads as {(row['KeyName'], row['KeyType'], row['KeyFingerprint'])!r}, expected "
        f"{(name, 'ed25519', fingerprint)!r}"
    )
    parts = row.get("PublicKey", "").split()
    assert parts[:2] == [key_type, blob_b64], (
        f"the retained public key reads {row.get('PublicKey')!r}, expected {key_type} {blob_b64}"
    )
    retained = serialization.load_ssh_public_key(" ".join(parts[:2]).encode())
    raw = serialization.Encoding.Raw, serialization.PublicFormat.Raw
    assert retained.public_bytes(*raw) == private.public_key().public_bytes(*raw), (
        "the retained public key is not the public half of the generated private key"
    )

    ec2.delete_key_pair(KeyPairId=key_pair_id)
    deadline = time.monotonic() + 60.0
    while _described_or_none(ec2, key_pair_id) and time.monotonic() < deadline:
        time.sleep(2)
    code, message = _refusal(
        lambda: ec2.describe_key_pairs(KeyPairIds=[key_pair_id], IncludePublicKey=True)
    )
    assert (code, message) == (
        "InvalidKeyPair.NotFound", f"The keyPairId '{key_pair_id}' does not exist"
    ), f"reading the deleted pair by id was answered {code!r}: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
