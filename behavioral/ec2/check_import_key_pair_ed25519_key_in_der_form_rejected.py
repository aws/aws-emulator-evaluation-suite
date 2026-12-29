"""import-key-pair-ed25519-key-in-der-form-rejected."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from behavioral_harness import tags

CHECK = "import-key-pair-ed25519-key-in-der-form-rejected"
GROUP = "error-semantics"
SERVICES = ["ec2"]

def _refusal(call):
    """Run ``call`` and hand back ``(code, message)``; a call that goes through is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _der_text(public_key) -> bytes:
    """The key's SubjectPublicKeyInfo DER, base64 encoded as a key file holds it."""
    return base64.b64encode(
        public_key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )


def _listed(ec2, name, deadline):
    """DescribeKeyPairs for ``name``, retried while a new pair is not yet visible."""
    while True:
        try:
            return ec2.describe_key_pairs(KeyNames=[name])["KeyPairs"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidKeyPair.NotFound" or time.monotonic() > deadline:
                raise
        time.sleep(1)


def _drop_key(ec2, name):
    def undo():
        ec2.delete_key_pair(KeyName=name)

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ImportKeyPair takes base64 DER material only for RSA: an Ed25519 key in that form is refused
    InvalidKey.Format, while the same key in OpenSSH form and an RSA key in DER form both import.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/create-key-pairs.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ImportKeyPair.html
    """
    ec2 = ctx.client("ec2")
    marks = [{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": CHECK}]}]

    # Accepted neighbour: an RSA key in the same base64 DER form.
    rsa_public = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    rsa_name = ctx.unique_name("sim2real-kp-rsader-")
    ctx.on_cleanup(_drop_key(ec2, rsa_name))
    rsa_import = ec2.import_key_pair(
        KeyName=rsa_name, PublicKeyMaterial=_der_text(rsa_public), TagSpecifications=marks
    )
    rsa_der = rsa_public.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    md5 = ":".join(f"{b:02x}" for b in hashlib.md5(rsa_der).digest())
    assert (rsa_import.get("KeyName"), rsa_import.get("KeyFingerprint")) == (rsa_name, md5), (
        f"the RSA key imported from DER reported {rsa_import!r}, expected name {rsa_name!r} "
        f"and the MD5 of its DER {md5!r}"
    )
    assert re.fullmatch(r"key-[0-9a-f]+", rsa_import.get("KeyPairId") or ""), (
        "the RSA import answered a KeyPairId that is not key- followed by hex digits"
    )

    ed_public = ed25519.Ed25519PrivateKey.generate().public_key()
    ed_name = ctx.unique_name("sim2real-kp-edder-")
    # Registered first so that an import wrongly accepted below is still removed.
    ctx.on_cleanup(_drop_key(ec2, ed_name))
    got = _refusal(
        lambda: ec2.import_key_pair(
            KeyName=ed_name, PublicKeyMaterial=_der_text(ed_public), TagSpecifications=marks
        )
    )
    code, message = got
    assert code == "InvalidKey.Format", f"the Ed25519 key in DER form answered code {code!r}"
    assert message == "Key is not in valid OpenSSH public key format", (
        f"the Ed25519 key in DER form answered message {message!r}"
    )

    got = _refusal(lambda: ec2.describe_key_pairs(KeyNames=[ed_name]))
    gone = ("InvalidKeyPair.NotFound", f"The key pair '{ed_name}' does not exist")
    assert got == gone, f"after the refused import DescribeKeyPairs answered {got!r}, expected {gone!r}"

    # The same Ed25519 key in OpenSSH form imports under the same name.
    openssh = ed_public.public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    ed_import = ec2.import_key_pair(
        KeyName=ed_name, PublicKeyMaterial=openssh, TagSpecifications=marks
    )
    assert ed_import.get("KeyName") == ed_name, f"the OpenSSH import answered {ed_import!r}"
    ed_id = ed_import.get("KeyPairId") or ""
    assert re.fullmatch(r"key-[0-9a-f]+", ed_id), (
        "the OpenSSH import answered a KeyPairId that is not key- followed by hex digits"
    )
    assert ed_id != rsa_import["KeyPairId"], "the two imported pairs answered the same KeyPairId"
    left = ctx.time_left()
    left = 120.0 if left is None else left
    pairs = _listed(ec2, ed_name, time.monotonic() + max(5.0, min(60.0, left - 30.0)))
    seen = [(p.get("KeyPairId"), p.get("KeyType")) for p in pairs]
    assert seen == [(ed_id, "ed25519")], (
        f"DescribeKeyPairs({ed_name!r}) listed {seen!r}, expected the imported ed25519 pair alone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
