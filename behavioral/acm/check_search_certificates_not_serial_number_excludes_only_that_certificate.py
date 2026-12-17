"""search-certificates-not-serial-number-excludes-only-that-certificate."""
from __future__ import annotations

import datetime
import secrets
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "search-certificates-not-serial-number-excludes-only-that-certificate"
GROUP = "search"
SERVICES = ["acm"]


def _serial_bytes() -> bytes:
    """Sixteen random bytes whose leading byte keeps the DER integer positive and unpadded."""
    return bytes([0x10 + secrets.randbelow(0x70)]) + secrets.token_bytes(15)


def _colon_hex(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _issue(host: str, serial: bytes) -> tuple[bytes, bytes]:
    """A self-signed P-256 leaf for ``host`` carrying ``serial``; certificate and key in PEM."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(int.from_bytes(serial, "big"))
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=45))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem_key = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return cert.public_bytes(serialization.Encoding.PEM), pem_key


def _delete_quietly_if_gone(acm, arn: str):
    def undo() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _arns(acm, statement: dict) -> dict[str, dict]:
    """Every search result for ``statement`` across all pages, keyed by certificate ARN."""
    found: dict[str, dict] = {}
    kwargs: dict = {"FilterStatement": statement, "MaxResults": 100}
    while True:
        page = acm.search_certificates(**kwargs)
        for item in page["Results"]:
            found[item["CertificateArn"]] = item
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A SerialNumber filter selects exactly the certificate carrying that serial, and the same
    filter under Not selects every other certificate in scope, so Not is a true complement.
    """
    acm = ctx.client("acm")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    serials = {}
    arns = {}
    for label in ("kept", "dropped"):
        host = f"{ctx.unique_name('sim2real-sn-')}.example.com"
        raw = _serial_bytes()
        cert_pem, key_pem = _issue(host, raw)
        arn = acm.import_certificate(Certificate=cert_pem, PrivateKey=key_pem, Tags=tag)[
            "CertificateArn"
        ]
        ctx.on_cleanup(_delete_quietly_if_gone(acm, arn))
        serials[label] = _colon_hex(raw)
        arns[label] = arn

    # The serial ACM parsed from each imported certificate is the one the check minted.
    for label, arn in arns.items():
        described = acm.describe_certificate(CertificateArn=arn)["Certificate"]
        assert described["Serial"] == serials[label], (
            f"DescribeCertificate Serial of the {label} certificate is {described['Serial']!r}, "
            f"expected {serials[label]!r}"
        )

    scope = {"Or": [{"Filter": {"CertificateArn": a}} for a in arns.values()]}
    deadline = time.monotonic() + 120
    in_scope = _arns(acm, scope)
    while set(in_scope) != set(arns.values()):
        assert time.monotonic() < deadline, (
            f"the search index held {len(in_scope)} of the 2 imported certificates after 120 s"
        )
        time.sleep(2)
        in_scope = _arns(acm, scope)
    for label, arn in arns.items():
        indexed = in_scope[arn]["X509Attributes"]["SerialNumber"]
        assert indexed == serials[label], (
            f"SearchCertificates reports serial {indexed!r} for the {label} certificate, "
            f"expected {serials[label]!r}"
        )

    by_serial = {"Filter": {"X509AttributeFilter": {"SerialNumber": serials["dropped"]}}}
    matched = _arns(acm, {"And": [scope, by_serial]})
    assert set(matched) == {arns["dropped"]}, (
        f"the SerialNumber filter matched {len(matched)} certificate(s) in scope; "
        f"dropped matched: {arns['dropped'] in matched}, kept matched: {arns['kept'] in matched}"
    )

    complement = _arns(acm, {"And": [scope, {"Not": by_serial}]})
    assert set(complement) == {arns["kept"]}, (
        f"Not(SerialNumber) matched {len(complement)} certificate(s) in scope; "
        f"kept matched: {arns['kept'] in complement}, "
        f"dropped matched: {arns['dropped'] in complement}"
    )

    # Unscoped, the serial filter still finds only its own certificate among the two.
    account_wide = _arns(acm, by_serial)
    own = {label for label, arn in arns.items() if arn in account_wide}
    assert own == {"dropped"}, f"an unscoped SerialNumber search returned the {sorted(own)!r} ones"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
