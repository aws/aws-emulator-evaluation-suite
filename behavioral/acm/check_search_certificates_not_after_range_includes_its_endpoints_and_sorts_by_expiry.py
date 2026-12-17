"""search-certificates-not-after-range-includes-its-endpoints-and-sorts-by-expiry."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "search-certificates-not-after-range-includes-its-endpoints-and-sorts-by-expiry"
GROUP = "search"
SERVICES = ["acm"]

_DAY = datetime.timedelta(days=1)


def _expiring(cn: str, not_before: datetime.datetime, not_after: datetime.datetime):
    """A self-signed P-256 certificate valid from ``not_before`` to ``not_after``, as PEM."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    secret = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return cert.public_bytes(serialization.Encoding.PEM), secret


def _cleanup(acm, arn: str):
    def undo() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _ordered(acm, statement: dict, **sort) -> list[str]:
    """ARNs in the order SearchCertificates returns them, across every page."""
    out: list[str] = []
    args: dict = {"FilterStatement": statement, **sort}
    while True:
        page = acm.search_certificates(**args)
        out.extend(r["CertificateArn"] for r in page["Results"])
        if "NextToken" not in page:
            return out
        args["NextToken"] = page["NextToken"]


def _window(start: datetime.datetime, end: datetime.datetime) -> dict:
    return {"Filter": {"X509AttributeFilter": {"NotAfter": {"Start": start, "End": end}}}}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A NotAfter range selects the certificates expiring inside it, endpoints included, and
    SortBy NOT_AFTER orders them by expiry in either direction.
    """
    acm = ctx.client("acm")
    start = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) - _DAY
    expiries = {"soon": start + 21 * _DAY, "middle": start + 35 * _DAY, "late": start + 49 * _DAY}
    arn = {}
    for label, not_after in expiries.items():
        cn = f"{ctx.unique_name('sim2real-na-')}.example.com"
        cert_pem, key_pem = _expiring(cn, start, not_after)
        arn[label] = acm.import_certificate(
            Certificate=cert_pem, PrivateKey=key_pem, Tags=[{"Key": "sim2real", "Value": CHECK}]
        )["CertificateArn"]
        ctx.on_cleanup(_cleanup(acm, arn[label]))
    name = {a: label for label, a in arn.items()}
    scope = {"Or": [{"Filter": {"CertificateArn": a}} for a in arn.values()]}

    def chosen(window: dict) -> list[str]:
        return sorted(name[a] for a in _ordered(acm, {"And": [scope, window]}))

    deadline = time.monotonic() + 120
    indexed = acm.search_certificates(FilterStatement=scope)["Results"]
    while len(indexed) < 3:
        assert time.monotonic() < deadline, f"{len(indexed)} of 3 certificates indexed after 120 s"
        time.sleep(2)
        indexed = acm.search_certificates(FilterStatement=scope)["Results"]
    for item in indexed:
        label = name[item["CertificateArn"]]
        reported = item["X509Attributes"]["NotAfter"]
        assert reported == expiries[label], (
            f"the {label} certificate is indexed with NotAfter {reported.isoformat()}, "
            f"expected {expiries[label].isoformat()}"
        )

    got = chosen(_window(start + 14 * _DAY, start + 28 * _DAY))
    assert got == ["soon"], f"a window around the first expiry selected {got!r}"

    got = chosen(_window(start + 28 * _DAY, start + 56 * _DAY))
    assert got == ["late", "middle"], f"a window over the last two expiries selected {got!r}"

    # Both bounds are inclusive: a range that starts and ends on one expiry selects it.
    got = chosen(_window(expiries["middle"], expiries["middle"]))
    assert got == ["middle"], f"a zero-width range on the middle expiry selected {got!r}"

    got = chosen(_window(expiries["soon"] + datetime.timedelta(seconds=1), expiries["late"]))
    assert got == ["late", "middle"], f"a range starting one second late selected {got!r}"

    got = chosen(_window(start + 50 * _DAY, start + 70 * _DAY))
    assert got == [], f"a window after every expiry selected {got!r}"

    up = [name[a] for a in _ordered(acm, scope, SortBy="NOT_AFTER", SortOrder="ASCENDING")]
    assert up == ["soon", "middle", "late"], f"ascending NOT_AFTER order was {up!r}"
    down = [name[a] for a in _ordered(acm, scope, SortBy="NOT_AFTER", SortOrder="DESCENDING")]
    assert down == ["late", "middle", "soon"], f"descending NOT_AFTER order was {down!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
