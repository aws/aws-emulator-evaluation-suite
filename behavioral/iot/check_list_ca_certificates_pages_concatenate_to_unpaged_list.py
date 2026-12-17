"""list-ca-certificates-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "list-ca-certificates-pages-concatenate-to-unpaged-list"
GROUP = "ca-certificate"
SERVICES = ["iot"]

_MAX_PAGES = 200


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _self_signed_ca(common_name: str) -> str:
    """A PEM self-signed CA certificate whose subject is unique to this run."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Corp"),
        ]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _walk(iot, own: set, page_size=None) -> list:
    """Every page of ListCACertificates in order, keeping only this check's ids."""
    seen: list = []
    marker = None
    for _ in range(_MAX_PAGES):
        kwargs = {} if page_size is None else {"pageSize": page_size}
        if marker:
            kwargs["marker"] = marker
        page = iot.list_ca_certificates(**kwargs)
        items = page["certificates"]
        if page_size is not None:
            assert len(items) <= page_size, f"a page of size {page_size} held {len(items)} certificates"
        seen.extend(c["certificateId"] for c in items if c["certificateId"] in own)
        marker = page.get("nextMarker")
        if not marker:
            return seen
    raise AssertionError(f"ListCACertificates still returned a marker after {_MAX_PAGES} pages")


def _poll_walk(iot, own: set, want: list, page_size=None) -> list:
    """Re-walk the listing until the own ids it holds equal ``want`` as a set; raise on timeout."""
    deadline = time.monotonic() + 60
    while True:
        got = _walk(iot, own, page_size)
        if sorted(got) == sorted(want):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"after 60 s the listing held {got!r}, expected the set {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListCACertificates paged one certificate at a time yields the same CA certificates as the
    unpaged list, each exactly once, and a deleted CA leaves every page while the others stay."""
    iot = ctx.client("iot")
    ids: list = []
    for i in range(3):
        pem = _self_signed_ca(ctx.unique_name(f"sim2real-ca{i}-"))
        reg = iot.register_ca_certificate(
            caCertificate=pem,
            certificateMode="SNI_ONLY",
            setAsActive=False,
            tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        cid = reg["certificateId"]
        assert re.fullmatch(r"[0-9a-f]{64}", cid), (
            f"CA certificateId is not 64 lowercase hex digits: {len(cid)} chars"
        )
        ctx.on_cleanup(
            _teardown(lambda c=cid: iot.delete_ca_certificate(certificateId=c), "ResourceNotFoundException")
        )
        ids.append(cid)
    own = set(ids)

    unpaged = _poll_walk(iot, own, ids)
    paged = _poll_walk(iot, own, ids, page_size=1)
    assert len(paged) == len(set(paged)), f"a CA certificate appeared on two pages: {paged!r}"
    assert sorted(paged) == sorted(unpaged), (
        f"pages of one concatenated to {paged!r}, the unpaged list reads {unpaged!r}"
    )

    gone = ids[0]
    iot.delete_ca_certificate(certificateId=gone)
    rest = [c for c in paged if c != gone]
    after = _poll_walk(iot, own, rest, page_size=1)
    assert len(after) == len(set(after)), f"a CA certificate appeared on two pages: {after!r}"
    assert gone not in after, f"the deleted CA certificate is still listed: {after!r}"
    assert sorted(after) == sorted(rest), f"after the delete the pages held {after!r}, expected {rest!r}"

    got = _refusal(lambda: iot.describe_ca_certificate(certificateId=gone))
    expected = ("ResourceNotFoundException", "Requested CA Certificate does not exist.")
    assert got == expected, f"describing the deleted CA certificate gave {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
