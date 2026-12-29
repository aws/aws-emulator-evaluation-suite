"""import-crl-trust-anchor-alias-arn-rejected."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-crl-trust-anchor-alias-arn-rejected"
GROUP = "aliases"
SERVICES = ["rolesanywhere"]

_LABEL = [{"key": "sim2real", "value": "crl-alias-arn"}]
# The model's Uuid pattern for trust anchor and CRL ids.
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


def _ca_and_crl(label: str):
    """A P-256 root CA in PEM form and a DER CRL it signs revoking one serial number."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])
    now = datetime.datetime.now(datetime.timezone.utc)
    ca = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=10))
        .not_valid_after(now + datetime.timedelta(days=3))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                       critical=True)
        .sign(key, hashes.SHA256())
    )
    revoked = (x509.RevokedCertificateBuilder().serial_number(4242)
               .revocation_date(now - datetime.timedelta(minutes=5)).build())
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(subject)
        .last_update(now - datetime.timedelta(minutes=5))
        .next_update(now + datetime.timedelta(days=2))
        .add_revoked_certificate(revoked)
        .sign(key, hashes.SHA256())
    )
    pem = ca.public_bytes(serialization.Encoding.PEM).decode("ascii")
    return pem, crl.public_bytes(serialization.Encoding.DER)


def _crl_names(ra, wanted: set, ctx) -> dict:
    """{name: crlId} for the CRLs in ``wanted`` that ListCrls returns, paging to the end."""
    found, token = {}, None
    while (ctx.time_left() or 900.0) > 10:
        page = ra.list_crls(**({"nextToken": token} if token else {}))
        found.update({c["name"]: c["crlId"] for c in page.get("crls", []) if c["name"] in wanted})
        token = page.get("nextToken")
        if not token:
            break
    return found


def _delete_crls_named(ra, name: str, ctx) -> None:
    """Delete every CRL called ``name``."""
    for crl_id in _crl_names(ra, {name}, ctx).values():
        _teardown(lambda i=crl_id: ra.delete_crl(crlId=i), "ResourceNotFoundException")()


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ImportCrl does not accept a trust anchor's alias ARN as trustAnchorArn: it answers
    ResourceNotFoundException and stores nothing, while the canonical ARN imports the same CRL.
    """
    ra = ctx.client("rolesanywhere")
    pem, crl_der = _ca_and_crl(ctx.unique_name("sim2real-crl-root-"))
    alias = ctx.unique_name("sim2real-crl-anchor-")
    anchor = ra.create_trust_anchor(
        name=ctx.unique_name("sim2real-ta-crl-"), aliasName=alias, enabled=False, tags=_LABEL,
        source={"sourceType": "CERTIFICATE_BUNDLE", "sourceData": {"x509CertificateData": pem}},
    )["trustAnchor"]
    ctx.on_cleanup(_teardown(lambda i=anchor["trustAnchorId"]: ra.delete_trust_anchor(
        trustAnchorId=i), "ResourceNotFoundException"))
    alias_arn = anchor["aliasArn"]
    anchor_id = anchor["trustAnchorId"]
    assert _ID.fullmatch(anchor_id), "trustAnchorId is not a UUID"

    # The alias ARN does identify the trust anchor where the API accepts one.
    via_alias, pause = None, 1.0
    for _ in range(8):
        try:
            via_alias = ra.get_trust_anchor(trustAnchorId=alias_arn)["trustAnchor"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            time.sleep(pause)
            pause = min(pause * 2, 15.0)
    assert via_alias is not None and via_alias["trustAnchorId"] == anchor_id, (
        f"GetTrustAnchor by alias ARN never returned the trust anchor: {via_alias!r}")

    refused_name = ctx.unique_name("sim2real-crl-by-alias-")
    accepted_name = ctx.unique_name("sim2real-crl-by-arn-")
    # Should the alias ARN be accepted, the CRL it made is found by name and removed.
    ctx.on_cleanup(lambda: _delete_crls_named(ra, refused_name, ctx))
    code, message = _refusal(lambda: ra.import_crl(
        name=refused_name, crlData=crl_der, trustAnchorArn=alias_arn, enabled=False, tags=_LABEL))
    assert code == "ResourceNotFoundException", (
        f"an alias ARN as trustAnchorArn was refused with {code!r}: {message!r}")
    # The service reads the ID as the path segment after the ARN's first slash.
    read_as = alias_arn.split(":", 5)[5].split("/")[1]
    assert message == f"Unable to find Trust Anchor with ID {read_as}.", (
        f"refusal message was {message!r}")

    crl = ra.import_crl(name=accepted_name, crlData=crl_der, enabled=False, tags=_LABEL,
                        trustAnchorArn=anchor["trustAnchorArn"])["crl"]
    ctx.on_cleanup(_teardown(lambda i=crl["crlId"]: ra.delete_crl(crlId=i),
                             "ResourceNotFoundException"))
    assert _ID.fullmatch(crl["crlId"]), "crlId is not a UUID"
    assert crl["trustAnchorArn"] == anchor["trustAnchorArn"], (
        f"imported CRL links {crl['trustAnchorArn']!r}")

    listed, pause = {}, 1.0
    for _ in range(8):
        listed = _crl_names(ra, {refused_name, accepted_name}, ctx)
        if accepted_name in listed:
            break
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    assert listed.get(accepted_name) == crl["crlId"], f"ListCrls showed {listed!r}"
    assert refused_name not in listed, "the refused import left a CRL behind"
    stored = ra.get_crl(crlId=crl["crlId"])["crl"]
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    # GetCrl returns the imported CRL PEM-encoded.
    served = x509.load_pem_x509_crl(bytes(stored["crlData"])).public_bytes(serialization.Encoding.DER)
    assert served == crl_der, f"GetCrl served a different CRL ({len(served)} DER bytes)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
