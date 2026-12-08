"""import-certificate-chain-over-length-rejected."""
from __future__ import annotations

import datetime
import re

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "import-certificate-chain-over-length-rejected"
GROUP = "validation"
SERVICES = ["acm"]

# ImportCertificate's CertificateChain blob is bounded at 2097152 bytes; the issuer's PEM is
# padded with trailing newlines to land exactly on each side of the bound.
_CHAIN_LIMIT = 2097152


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the import to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _issue(subject_cn: str, issuer_key, issuer_name, *, is_ca: bool):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name or subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=3))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if not is_ca:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(subject_cn)]), critical=False
        )
    return key, builder.sign(issuer_key or key, hashes.SHA256())


def _arns_for(acm, domain: str) -> list[str]:
    pages = acm.get_paginator("list_certificates").paginate(
        Includes={"keyTypes": ["EC_prime256v1"]}, CertificateStatuses=["ISSUED"]
    )
    return [
        c["CertificateArn"]
        for page in pages
        for c in page["CertificateSummaryList"]
        if c["DomainName"] == domain
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ImportCertificate refuses a CertificateChain of 2097153 bytes with a length
    ValidationException, while the same chain at exactly 2097152 bytes imports with its issuer."""
    acm = ctx.client("acm")
    domain = f"{ctx.unique_name('sim2real-behav-acmchain-').lower()}.example.com"
    ca_key, ca_cert = _issue(f"issuer.{domain}", None, None, is_ca=True)
    leaf_key, leaf = _issue(domain, ca_key, ca_cert.subject, is_ca=False)
    cert_pem = leaf.public_bytes(serialization.Encoding.PEM)
    key_pem = leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    at_limit = ca_pem + b"\n" * (_CHAIN_LIMIT - len(ca_pem))
    over_limit = at_limit + b"\n"
    tags_ = [{"Key": "sim2real", "Value": CHECK}]

    def _import(chain: bytes) -> str:
        return acm.import_certificate(
            Certificate=cert_pem, PrivateKey=key_pem, CertificateChain=chain, Tags=tags_
        )["CertificateArn"]

    code, message = _error(lambda: _import(over_limit))
    assert code == "ValidationException", f"a {len(over_limit)}-byte chain was refused with {code!r}"
    assert message == (
        "1 validation error detected: Value at 'certificateChain' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_CHAIN_LIMIT}"
    ), f"unexpected refusal message {message!r}"
    assert _arns_for(acm, domain) == [], "the refused import left a certificate for its domain"

    arn = _import(at_limit)
    ctx.on_cleanup(
        _teardown(lambda: acm.delete_certificate(CertificateArn=arn), "ResourceNotFoundException")
    )
    pattern = rf"^arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}$"
    assert re.match(pattern, arn), f"imported certificate ARN has an unexpected shape: {arn!r}"

    got = acm.get_certificate(CertificateArn=arn)
    chain = x509.load_pem_x509_certificates(got["CertificateChain"].encode())
    assert [c.fingerprint(hashes.SHA256()) for c in chain] == [ca_cert.fingerprint(hashes.SHA256())], (
        f"the stored chain holds {len(chain)} certificate(s), not exactly the issuer imported"
    )
    stored = x509.load_pem_x509_certificate(got["Certificate"].encode())
    assert stored.fingerprint(hashes.SHA256()) == leaf.fingerprint(hashes.SHA256()), (
        "GetCertificate returned a certificate other than the one imported"
    )
    described = acm.describe_certificate(CertificateArn=arn)["Certificate"]
    assert described["Issuer"] == f"issuer.{domain}", f"Issuer is {described['Issuer']!r}"
    assert described["KeyAlgorithm"] == "EC-prime256v1", f"KeyAlgorithm is {described['KeyAlgorithm']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
