"""search-certificates-dns-name-equals-is-exact-while-contains-matches-a-fragment."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "search-certificates-dns-name-equals-is-exact-while-contains-matches-a-fragment"
GROUP = "search"
SERVICES = ["acm"]


def _leaf(common_name: str, alt_names: list[str]) -> tuple[bytes, bytes]:
    """PEM certificate and key: self-signed P-256, subject CN plus the given DNS SANs."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=30))
        .not_valid_after(now + datetime.timedelta(days=60))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in alt_names]), critical=False
        )
    )
    cert = builder.sign(key, hashes.SHA256())
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ),
    )


def _remove(acm, arn: str):
    def undo() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _matches(acm, statement: dict) -> set[str]:
    """ARNs of every certificate the statement selects, following NextToken to the end."""
    seen: set[str] = set()
    request: dict = {"FilterStatement": statement}
    while True:
        page = acm.search_certificates(**request)
        seen.update(r["CertificateArn"] for r in page["Results"])
        token = page.get("NextToken")
        if not token:
            return seen
        request["NextToken"] = token


def _dns(value: str, op: str) -> dict:
    return {
        "Filter": {
            "X509AttributeFilter": {
                "SubjectAlternativeName": {"DnsName": {"Value": value, "ComparisonOperator": op}}
            }
        }
    }


def _cn(value: str, op: str) -> dict:
    return {
        "Filter": {
            "X509AttributeFilter": {
                "Subject": {"CommonName": {"Value": value, "ComparisonOperator": op}}
            }
        }
    }


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """EQUALS on a SAN DNS name or subject CN selects only the certificate holding that exact
    name, while CONTAINS on a shared fragment selects every certificate carrying it.
    """
    acm = ctx.client("acm")
    token = ctx.unique_name("sim2real-dn-").lower()
    zone = f"{token}.example.com"
    names = {
        "web": (f"www.{zone}", [f"www.{zone}", f"api.{zone}"]),
        "mail": (f"mail.{zone}", [f"mail.{zone}"]),
    }
    arn_of: dict[str, str] = {}
    for label, (cn, sans) in names.items():
        cert_pem, key_pem = _leaf(cn, sans)
        arn = acm.import_certificate(
            Certificate=cert_pem,
            PrivateKey=key_pem,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["CertificateArn"]
        ctx.on_cleanup(_remove(acm, arn))
        arn_of[label] = arn
    label_of = {arn: label for label, arn in arn_of.items()}

    def labels(statement: dict) -> list[str]:
        return sorted(label_of.get(a, "foreign") for a in _matches(acm, statement))

    # Both certificates carry the unique fragment; wait until the index serves them both.
    deadline = time.monotonic() + 120
    got = labels(_dns(token, "CONTAINS"))
    while got != ["mail", "web"]:
        assert time.monotonic() < deadline, f"CONTAINS {token!r} still selects {got!r} after 120 s"
        time.sleep(2)
        got = labels(_dns(token, "CONTAINS"))

    # The search result carries the SANs exactly as the certificate encodes them.
    web = acm.search_certificates(FilterStatement={"Filter": {"CertificateArn": arn_of["web"]}})
    alt = sorted(g["DnsName"] for g in web["Results"][0]["X509Attributes"]["SubjectAlternativeNames"])
    assert alt == sorted(names["web"][1]), f"indexed SANs of the web certificate are {alt!r}"

    got = labels(_dns(f"api.{zone}", "EQUALS"))
    assert got == ["web"], f"EQUALS on the second SAN selected {got!r}, expected ['web']"

    got = labels(_dns(f"mail.{zone}", "EQUALS"))
    assert got == ["mail"], f"EQUALS on the mail SAN selected {got!r}, expected ['mail']"

    got = labels(_dns(zone, "EQUALS"))
    assert got == [], f"EQUALS on the shared parent name, held by no SAN, selected {got!r}"

    got = labels(_dns(f"api.{token}", "CONTAINS"))
    assert got == ["web"], f"CONTAINS on a fragment of one SAN selected {got!r}, expected ['web']"

    # The subject CN is matched on its own field: api.<zone> is a SAN of web but not its CN.
    got = labels(_cn(f"www.{zone}", "EQUALS"))
    assert got == ["web"], f"EQUALS on the web CN selected {got!r}, expected ['web']"

    got = labels(_cn(f"api.{zone}", "EQUALS"))
    assert got == [], f"EQUALS on a name that is only a SAN, as a CN, selected {got!r}"

    got = labels(_cn(token, "CONTAINS"))
    assert got == ["mail", "web"], f"CN CONTAINS on the shared fragment selected {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
