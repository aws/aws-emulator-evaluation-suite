"""trust-anchor-alias-held-by-another-rejected."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trust-anchor-alias-held-by-another-rejected"
GROUP = "aliases"
SERVICES = ["rolesanywhere"]

_LABEL = [{"key": "sim2real", "value": "alias-unique"}]
# The model's Uuid pattern for trust anchor ids.
_ID = re.compile(r"[a-f0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises with its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _root_pem(label: str) -> str:
    """A self-signed P-256 CA certificate in PEM form."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=3))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                       critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _names_listed(ra, wanted: set, ctx) -> set:
    """Which of ``wanted`` trust anchor names ListTrustAnchors returns, paging to the end."""
    seen, token = set(), None
    while (ctx.time_left() or 900.0) > 30:
        page = ra.list_trust_anchors(**({"nextToken": token} if token else {}))
        seen |= {t["name"] for t in page.get("trustAnchors", []) if t["name"] in wanted}
        token = page.get("nextToken")
        if not token:
            break
    return seen


def _delete_named(ra, name: str, ctx) -> None:
    """Delete every trust anchor called ``name``."""
    token = None
    while (ctx.time_left() or 900.0) > 10:
        page = ra.list_trust_anchors(**({"nextToken": token} if token else {}))
        for anchor in page.get("trustAnchors", []):
            if anchor["name"] == name:
                _teardown(lambda i=anchor["trustAnchorId"]: ra.delete_trust_anchor(
                    trustAnchorId=i), "ResourceNotFoundException")()
        token = page.get("nextToken")
        if not token:
            break


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateTrustAnchor refuses an alias another trust anchor holds with a ValidationException and
    creates nothing, accepts a case variant of it, and the alias is taken once its holder drops it.
    """
    ra = ctx.client("rolesanywhere")
    alias = ctx.unique_name("sim2real-shared-alias-").lower()
    variant = alias[0].upper() + alias[1:]

    def source():
        pem = _root_pem(ctx.unique_name("sim2real-uniq-root-"))
        return {"sourceType": "CERTIFICATE_BUNDLE", "sourceData": {"x509CertificateData": pem}}

    first = ra.create_trust_anchor(name=ctx.unique_name("sim2real-ta-holder-"), aliasName=alias,
                                   source=source(), enabled=False, tags=_LABEL)["trustAnchor"]
    ctx.on_cleanup(_teardown(lambda i=first["trustAnchorId"]: ra.delete_trust_anchor(
        trustAnchorId=i), "ResourceNotFoundException"))
    assert _ID.fullmatch(first["trustAnchorId"]), "holder trustAnchorId is not a UUID"
    assert first.get("aliasName") == alias, f"holder alias was {first.get('aliasName')!r}"

    refused_name = ctx.unique_name("sim2real-ta-clash-")
    # Should the clash be accepted, the anchor it made is found by name and removed.
    ctx.on_cleanup(lambda: _delete_named(ra, refused_name, ctx))
    code, message = _refusal(lambda: ra.create_trust_anchor(
        name=refused_name, aliasName=alias, source=source(), enabled=False, tags=_LABEL))
    assert code == "ValidationException", f"a held alias was refused with {code!r}: {message!r}"
    expected = f"Alias '{alias}' is already in use by another trust-anchor in this account"
    assert message == expected, f"refusal message was {message!r}"

    second = ra.create_trust_anchor(name=ctx.unique_name("sim2real-ta-variant-"),
                                    aliasName=variant, source=source(), enabled=False,
                                    tags=_LABEL)["trustAnchor"]
    ctx.on_cleanup(_teardown(lambda i=second["trustAnchorId"]: ra.delete_trust_anchor(
        trustAnchorId=i), "ResourceNotFoundException"))
    assert _ID.fullmatch(second["trustAnchorId"]), "variant trustAnchorId is not a UUID"
    assert second["trustAnchorId"] != first["trustAnchorId"], "two creates shared one id"
    assert second.get("aliasName") == variant, (
        f"the case variant was stored as {second.get('aliasName')!r}")
    assert second["aliasArn"] != first["aliasArn"], (
        f"two case variants share alias ARN {second['aliasArn']!r}")

    own = {first["name"], second["name"]}
    listed, pause = set(), 1.0
    for _ in range(8):
        listed = _names_listed(ra, own | {refused_name}, ctx)
        if own <= listed:
            break
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    assert refused_name not in listed, "the refused create left a trust anchor behind"
    assert {first["name"], second["name"]} <= listed, f"own trust anchors listed: {listed!r}"

    code, message = _refusal(lambda: ra.update_trust_anchor(
        trustAnchorId=second["trustAnchorId"], aliasName=alias))
    assert (code, message) == ("ValidationException", expected), (
        f"taking a held alias by update was answered {code!r}: {message!r}")
    unchanged = ra.get_trust_anchor(trustAnchorId=second["trustAnchorId"])["trustAnchor"]
    assert unchanged.get("aliasName") == variant, (
        f"a refused update changed the alias to {unchanged.get('aliasName')!r}")

    released = ra.update_trust_anchor(trustAnchorId=first["trustAnchorId"],
                                      aliasName="")["trustAnchor"]
    assert released.get("previousAliasName") == alias and released.get("aliasName") is None, (
        f"releasing left alias {released.get('aliasName')!r}, previous "
        f"{released.get('previousAliasName')!r}")

    # A released alias can take a short time to become free for another trust anchor.
    taken, pause = None, 1.0
    for _ in range(8):
        try:
            taken = ra.update_trust_anchor(trustAnchorId=second["trustAnchorId"],
                                           aliasName=alias)["trustAnchor"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("ValidationException", expected):
                raise
            time.sleep(pause)
            pause = min(pause * 2, 15.0)
    assert taken is not None, "the released alias was never accepted by another trust anchor"
    assert taken.get("aliasName") == alias and taken.get("previousAliasName") == variant, (
        f"after the move alias {taken.get('aliasName')!r}, previous "
        f"{taken.get('previousAliasName')!r}")
    assert taken["aliasArn"] == first["aliasArn"], f"moved alias ARN {taken['aliasArn']!r}"
    stored = ra.get_trust_anchor(trustAnchorId=second["trustAnchorId"])["trustAnchor"]
    assert stored.get("aliasName") == alias, f"GetTrustAnchor alias {stored.get('aliasName')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
