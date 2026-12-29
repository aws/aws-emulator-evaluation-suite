"""create-key-agreement-pairs-echo-request-and-read-back-by-arn."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from behavioral_harness import tags

CHECK = "create-key-agreement-pairs-echo-request-and-read-back-by-arn"
GROUP = "state"
SERVICES = ["payment-cryptography"]

_ONLY_DERIVE = {
    "Encrypt": False, "Decrypt": False, "Wrap": False, "Unwrap": False, "Generate": False,
    "Sign": False, "Verify": False, "DeriveKey": True, "NoRestrictions": False,
}


def _schedule_deletion(pc, arn: str):
    """Schedule ``arn`` for deletion at the 3-day minimum and read back DELETE_PENDING."""

    def undo() -> None:
        try:
            pc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException":
                raise
        state = pc.get_key(KeyIdentifier=arn)["Key"]["KeyState"]
        if state != "DELETE_PENDING":
            raise AssertionError(f"key left in state {state!r} after DeleteKey, not DELETE_PENDING")

    return undo


def _until(ctx, read, what: str):
    """Poll ``read`` until it returns something, within the check's remaining budget."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not appear before the deadline")
        time.sleep(2)


def _listed(pc, arn: str):
    """The ListKeys summary of ``arn``, paging to the end, or None."""
    for page in pc.get_paginator("list_keys").paginate():
        for summary in page["Keys"]:
            if summary["KeyArn"] == arn:
                return summary
    return None


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateKey echoes each K3 pair's own attributes, derive usage, exportability and enabled
    flag, its KeyArn reads the same key and KCV back through GetKey and ListKeys, and each pair
    has its own P-256 public key and KCV.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/APIReference/API_CreateKey.html
    """
    pc = ctx.client("payment-cryptography")
    attributes = {
        "KeyAlgorithm": "ECC_NIST_P256",
        "KeyClass": "ASYMMETRIC_KEY_PAIR",
        "KeyModesOfUse": {"DeriveKey": True},
        "KeyUsage": "TR31_K3_ASYMMETRIC_KEY_FOR_KEY_AGREEMENT",
    }
    requests = (
        ("TR31_K1_KEY_BLOCK_PROTECTION_KEY", False, True),
        ("TR31_P0_PIN_ENCRYPTION_KEY", True, False),
    )
    made = []
    points = set()
    for derive, exportable, enabled in requests:
        key = pc.create_key(
            KeyAttributes=attributes, DeriveKeyUsage=derive, Exportable=exportable,
            Enabled=enabled, Tags=[{"Key": "sim2real", "Value": derive}],
        )["Key"]
        ctx.on_cleanup(_schedule_deletion(pc, key["KeyArn"]))
        made.append((derive, exportable, enabled, key))

    for derive, exportable, enabled, key in made:
        arn = key["KeyArn"]
        assert re.fullmatch(
            rf"arn:aws[a-z-]*:payment-cryptography:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-zA-Z]{{16,64}}",
            arn,
        ), f"CreateKey returned a KeyArn of unexpected shape: {arn!r}"
        echoed = (key["KeyAttributes"], key.get("DeriveKeyUsage"), key["Exportable"], key["Enabled"])
        wanted = ({**attributes, "KeyModesOfUse": _ONLY_DERIVE}, derive, exportable, enabled)
        assert echoed == wanted, f"CreateKey echoed {echoed!r}, the request asked for {wanted!r}"
        assert (key["KeyOrigin"], key["KeyState"]) == ("AWS_PAYMENT_CRYPTOGRAPHY", "CREATE_COMPLETE"), (
            f"a generated pair reported origin {key['KeyOrigin']!r} and state {key['KeyState']!r}"
        )
        assert re.fullmatch(r"[0-9A-F]{8}", key["KeyCheckValue"]) and key["KeyCheckValueAlgorithm"] == "SHA_1", (
            f"the pair's KCV is {key['KeyCheckValue']!r} by {key['KeyCheckValueAlgorithm']!r}, "
            f"expected 8 hex digits by SHA_1"
        )

        got = pc.get_key(KeyIdentifier=arn)["Key"]
        read = (got["KeyArn"], got["KeyAttributes"], got.get("DeriveKeyUsage"), got["Exportable"],
                got["Enabled"], got["KeyCheckValue"])
        sent = (arn, key["KeyAttributes"], derive, exportable, enabled, key["KeyCheckValue"])
        assert read == sent, f"GetKey by the returned KeyArn read {read!r}, CreateKey returned {sent!r}"

        summary = _until(ctx, lambda a=arn: _listed(pc, a), "the created pair in ListKeys")
        assert (summary["KeyCheckValue"], summary["Enabled"], summary["Exportable"]) == (
            key["KeyCheckValue"], enabled, exportable
        ), f"ListKeys summarises the pair as {summary!r}"

        tagged = _until(ctx, lambda a=arn: pc.list_tags_for_resource(ResourceArn=a)["Tags"],
                        "the creation tag")
        assert tagged == [{"Key": "sim2real", "Value": derive}], (
            f"the tag set at creation reads back as {tagged!r}"
        )

        cert = x509.load_pem_x509_certificate(
            base64.b64decode(pc.get_public_key_certificate(KeyIdentifier=arn)["KeyCertificate"])
        )
        curve = cert.public_key().curve.name if isinstance(cert.public_key(), ec.EllipticCurvePublicKey) else None
        assert curve == "secp256r1", f"the pair's certificate carries a {curve!r} key, not P-256"
        points.add(cert.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))

    kcvs = {key["KeyCheckValue"] for *_, key in made}
    assert len(kcvs) == 2, f"two generated pairs share one KCV: {sorted(kcvs)!r}"
    assert len(points) == 2, "the two generated pairs' certificates carry the same public key"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
