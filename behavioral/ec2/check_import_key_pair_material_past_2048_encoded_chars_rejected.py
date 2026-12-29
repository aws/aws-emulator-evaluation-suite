"""import-key-pair-material-past-2048-encoded-chars-rejected."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "import-key-pair-material-past-2048-encoded-chars-rejected"
GROUP = "limits"
SERVICES = ["ec2"]

_ENCODED_CAP = 2048


def _refusal(call):
    """Run ``call`` and hand back ``(code, message)``; a call that goes through is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _padded(line: bytes, size: int) -> bytes:
    """``line`` with a comment of filler appended so the material is exactly ``size`` bytes."""
    return line + b" " + b"k" * (size - len(line) - 1)


def _forget(ec2, name):
    def undo():
        ec2.delete_key_pair(KeyName=name)

    return undo


def _visible(ec2, name, deadline):
    """DescribeKeyPairs for ``name``, retried while a new pair is not yet visible."""
    while True:
        try:
            return ec2.describe_key_pairs(KeyNames=[name])["KeyPairs"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidKeyPair.NotFound" or time.monotonic() > deadline:
                raise
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ImportKeyPair caps PublicKeyMaterial at 2048 characters once base64 encoded: 1536 bytes of
    material import, and 1537 bytes are refused InvalidParameterValue, leaving no key pair behind.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ImportKeyPair.html
    """
    ec2 = ctx.client("ec2")
    marks = [{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": CHECK}]}]
    public = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    line = public.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    largest = _ENCODED_CAP * 3 // 4

    at_cap = _padded(line, largest)
    assert len(base64.b64encode(at_cap)) == _ENCODED_CAP, "the material at the cap is miscounted"
    fits = ctx.unique_name("sim2real-kp-atcap-")
    ctx.on_cleanup(_forget(ec2, fits))
    imported = ec2.import_key_pair(KeyName=fits, PublicKeyMaterial=at_cap, TagSpecifications=marks)
    der = public.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    md5 = ":".join(f"{b:02x}" for b in hashlib.md5(der).digest())
    assert (imported.get("KeyName"), imported.get("KeyFingerprint")) == (fits, md5), (
        f"the import at the cap answered {imported!r}, expected name {fits!r} and the MD5 of "
        f"the key's DER {md5!r}"
    )
    pair_id = imported.get("KeyPairId") or ""
    assert re.fullmatch(r"key-[0-9a-f]+", pair_id), (
        "the import at the cap answered a KeyPairId that is not key- followed by hex digits"
    )
    left = ctx.time_left()
    left = 120.0 if left is None else left
    pairs = _visible(ec2, fits, time.monotonic() + max(5.0, min(60.0, left - 30.0)))
    seen = [(p.get("KeyPairId"), p.get("KeyFingerprint")) for p in pairs]
    assert seen == [(pair_id, md5)], (
        f"DescribeKeyPairs({fits!r}) listed {seen!r}, expected the pair imported at the cap"
    )

    past_cap = _padded(line, largest + 1)
    too_long = ctx.unique_name("sim2real-kp-pastcap-")
    # Registered first so that an import wrongly accepted below is still removed.
    ctx.on_cleanup(_forget(ec2, too_long))
    got = _refusal(
        lambda: ec2.import_key_pair(
            KeyName=too_long, PublicKeyMaterial=past_cap, TagSpecifications=marks
        )
    )
    want = (
        "InvalidParameterValue",
        "Value for parameter PublicKeyMaterial is invalid. "
        f"Length exceeds maximum of {_ENCODED_CAP}.",
    )
    assert got == want, f"material one byte past the cap answered {got!r}, expected {want!r}"

    got = _refusal(lambda: ec2.describe_key_pairs(KeyNames=[too_long]))
    gone = ("InvalidKeyPair.NotFound", f"The key pair '{too_long}' does not exist")
    assert got == gone, f"after the refused import DescribeKeyPairs answered {got!r}, expected {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
