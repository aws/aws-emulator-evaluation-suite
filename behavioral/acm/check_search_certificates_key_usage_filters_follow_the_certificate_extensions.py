"""search-certificates-key-usage-filters-follow-the-certificate-extensions."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from behavioral_harness import tags

CHECK = "search-certificates-key-usage-filters-follow-the-certificate-extensions"
GROUP = "search"
SERVICES = ["acm"]

# server: TLS server auth, digitalSignature + keyAgreement; client: TLS client auth, signature only.
_PROFILES = {
    "server": (ExtendedKeyUsageOID.SERVER_AUTH, True),
    "client": (ExtendedKeyUsageOID.CLIENT_AUTH, False),
}


def _with_usages(cn: str, eku_oid, key_agreement: bool) -> tuple[bytes, bytes]:
    """Self-signed P-256 PEM pair whose KeyUsage and ExtendedKeyUsage the caller chooses."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    begins = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
    usage = x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=key_agreement,
        key_cert_sign=False,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(begins)
        .not_valid_after(begins + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .add_extension(usage, critical=True)
        .add_extension(x509.ExtendedKeyUsage([eku_oid]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM), key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def _drop(acm, arn: str):
    def undo() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _hits(acm, statement: dict) -> list[dict]:
    results: list[dict] = []
    req: dict = {"FilterStatement": statement, "MaxResults": 50}
    while True:
        page = acm.search_certificates(**req)
        results += page["Results"]
        if not page.get("NextToken"):
            return results
        req["NextToken"] = page["NextToken"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ExtendedKeyUsage and KeyUsage filters select certificates by the extensions their DER
    encodes, and DescribeCertificate reports the same usages the search index filters on.
    """
    acm = ctx.client("acm")
    arns: dict[str, str] = {}
    for label, (eku, agreement) in _PROFILES.items():
        cn = f"{ctx.unique_name('sim2real-ku-')}.example.com"
        cert_pem, key_pem = _with_usages(cn, eku, agreement)
        arns[label] = acm.import_certificate(
            Certificate=cert_pem, PrivateKey=key_pem, Tags=[{"Key": "sim2real", "Value": CHECK}]
        )["CertificateArn"]
        ctx.on_cleanup(_drop(acm, arns[label]))
    who = {a: label for label, a in arns.items()}
    scope = {"Or": [{"Filter": {"CertificateArn": a}} for a in arns.values()]}

    described = {
        label: acm.describe_certificate(CertificateArn=a)["Certificate"] for label, a in arns.items()
    }
    server_eku = [u["Name"] for u in described["server"]["ExtendedKeyUsages"]]
    client_eku = [u["Name"] for u in described["client"]["ExtendedKeyUsages"]]
    assert (server_eku, client_eku) == (
        ["TLS_WEB_SERVER_AUTHENTICATION"],
        ["TLS_WEB_CLIENT_AUTHENTICATION"],
    ), f"DescribeCertificate extended key usages were server={server_eku!r} client={client_eku!r}"
    server_ku = sorted(u["Name"] for u in described["server"]["KeyUsages"])
    client_ku = sorted(u["Name"] for u in described["client"]["KeyUsages"])
    assert (server_ku, client_ku) == (["DIGITAL_SIGNATURE", "KEY_AGREEMENT"], ["DIGITAL_SIGNATURE"]), (
        f"DescribeCertificate key usages were server={server_ku!r} client={client_ku!r}"
    )

    deadline = time.monotonic() + 120
    while len(_hits(acm, scope)) < 2:
        assert time.monotonic() < deadline, "the two imported certificates were not indexed in 120 s"
        time.sleep(2)

    def picked(attribute: dict) -> list[str]:
        found = _hits(acm, {"And": [scope, {"Filter": {"X509AttributeFilter": attribute}}]})
        return sorted(who[r["CertificateArn"]] for r in found)

    got = picked({"ExtendedKeyUsage": "TLS_WEB_CLIENT_AUTHENTICATION"})
    assert got == ["client"], f"ExtendedKeyUsage TLS_WEB_CLIENT_AUTHENTICATION selected {got!r}"
    got = picked({"ExtendedKeyUsage": "TLS_WEB_SERVER_AUTHENTICATION"})
    assert got == ["server"], f"ExtendedKeyUsage TLS_WEB_SERVER_AUTHENTICATION selected {got!r}"
    got = picked({"ExtendedKeyUsage": "CODE_SIGNING"})
    assert got == [], f"ExtendedKeyUsage CODE_SIGNING, held by neither, selected {got!r}"
    got = picked({"KeyUsage": "KEY_AGREEMENT"})
    assert got == ["server"], f"KeyUsage KEY_AGREEMENT selected {got!r}"
    got = picked({"KeyUsage": "DIGITAL_SIGNATURE"})
    assert got == ["client", "server"], f"KeyUsage DIGITAL_SIGNATURE selected {got!r}"

    # The usages carried in each search result match the extensions DescribeCertificate read.
    for item in _hits(acm, scope):
        label = who[item["CertificateArn"]]
        attrs = item["X509Attributes"]
        expected = (server_eku, server_ku) if label == "server" else (client_eku, client_ku)
        assert (attrs["ExtendedKeyUsages"], sorted(attrs["KeyUsages"])) == expected, (
            f"the {label} search result carries EKU {attrs['ExtendedKeyUsages']!r} and "
            f"key usages {attrs['KeyUsages']!r}, expected {expected!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
