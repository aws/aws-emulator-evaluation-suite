"""imported-certificate-reports-its-own-validity-and-key."""
from __future__ import annotations

import datetime
import re

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "imported-certificate-reports-its-own-validity-and-key"
GROUP = "certificates"
SERVICES = ["dms"]

_KEY_BITS = 3072


def _self_signed(common_name: str, not_before: datetime.datetime, days: int) -> str:
    """A freshly keyed, self-signed CA certificate as PEM text."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=_KEY_BITS)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_before + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _epoch(value) -> float:
    assert isinstance(value, datetime.datetime), f"expected a timestamp, got {value!r}"
    return value.timestamp()


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ImportCertificate parses the PEM it is given: the validity window, key length and
    signing algorithm it reports are those of that certificate, and a read returns the same.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_ImportCertificate.html
    Reference: https://docs.aws.amazon.com/dms/latest/userguide/CHAP_Security.SSL.html
    """
    dms = ctx.client("dms")
    ident = ctx.unique_name("sim2real-cert-")
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    not_before = now - datetime.timedelta(hours=2)
    days = 397
    pem = _self_signed(f"{ident}.example.com", not_before, days)

    imported = dms.import_certificate(
        CertificateIdentifier=ident,
        CertificatePem=pem,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Certificate"]
    arn = imported["CertificateArn"]
    ctx.on_cleanup(
        _teardown(lambda a=arn: dms.delete_certificate(CertificateArn=a), "ResourceNotFoundFault")
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:dms:{re.escape(ctx.region)}:{ctx.account}:cert:[A-Z0-9]+", arn
    ), f"ImportCertificate returned an ARN of unexpected shape: {arn!r}"

    want_from = not_before.timestamp()
    want_to = (not_before + datetime.timedelta(days=days)).timestamp()

    def _assert_members(cert: dict, where: str) -> None:
        assert cert.get("CertificateIdentifier") == ident, (
            f"{where}: CertificateIdentifier was {cert.get('CertificateIdentifier')!r}"
        )
        assert cert.get("CertificateArn") == arn, f"{where}: ARN changed to a different value"
        assert cert.get("CertificateOwner") == ctx.account, (
            f"{where}: CertificateOwner is not the importing account (len "
            f"{len(str(cert.get('CertificateOwner')))})"
        )
        assert cert.get("CertificatePem") == pem, (
            f"{where}: CertificatePem does not echo the imported PEM "
            f"({len(str(cert.get('CertificatePem')))} chars vs {len(pem)})"
        )
        got_from = _epoch(cert.get("ValidFromDate"))
        got_to = _epoch(cert.get("ValidToDate"))
        assert got_from == want_from, (
            f"{where}: ValidFromDate {got_from!r} is not the certificate's notBefore {want_from!r}"
        )
        assert got_to == want_to, (
            f"{where}: ValidToDate {got_to!r} is not the certificate's notAfter {want_to!r}"
        )
        assert cert.get("KeyLength") == _KEY_BITS, (
            f"{where}: KeyLength {cert.get('KeyLength')!r}, expected {_KEY_BITS}"
        )
        assert cert.get("SigningAlgorithm") == "SHA256withRSA", (
            f"{where}: SigningAlgorithm {cert.get('SigningAlgorithm')!r}, expected 'SHA256withRSA'"
        )
        assert isinstance(cert.get("CertificateCreationDate"), datetime.datetime), (
            f"{where}: CertificateCreationDate {cert.get('CertificateCreationDate')!r}"
        )

    _assert_members(imported, "ImportCertificate")

    listed = dms.describe_certificates(
        Filters=[{"Name": "certificate-arn", "Values": [arn]}]
    )["Certificates"]
    assert len(listed) == 1, f"a filter on the ARN returned {len(listed)} certificates"
    _assert_members(listed[0], "DescribeCertificates")
    assert listed[0]["CertificateCreationDate"] == imported["CertificateCreationDate"], (
        f"CertificateCreationDate moved from {imported['CertificateCreationDate']!r} "
        f"to {listed[0]['CertificateCreationDate']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
