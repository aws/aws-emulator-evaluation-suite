"""import-certificate-not-yet-valid-rejected."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "import-certificate-not-yet-valid-rejected"
GROUP = "validation"
SERVICES = ["acm"]

_CERT_ARN = re.compile(r"^arn:aws[a-z-]*:acm:[a-z0-9-]+:\d{12}:certificate/[0-9a-f-]{36}$")


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_certificate(acm, cert_arn):
    try:
        acm.delete_certificate(CertificateArn=cert_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _self_signed(key, common_name, not_before, not_after) -> bytes:
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Corp"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _listed(acm, domain):
    pages = acm.get_paginator("list_certificates").paginate()
    return [s["CertificateArn"] for p in pages for s in p["CertificateSummaryList"]
            if s["DomainName"] == domain]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ImportCertificate refuses a certificate whose NotBefore is still in the future, both as a
    new import and as a reimport over an existing ARN, which keeps serving its current certificate.
    """
    acm = ctx.client("acm")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    not_after = now + datetime.timedelta(days=30)

    current_domain = f"{ctx.unique_name('sim2real-now-').rstrip('-').lower()}.example.com"
    current_pem = _self_signed(key, current_domain, now - datetime.timedelta(hours=1), not_after)
    current_arn = acm.import_certificate(Certificate=current_pem, PrivateKey=key_pem, Tags=tag)[
        "CertificateArn"
    ]
    ctx.on_cleanup(lambda arn=current_arn: _delete_certificate(acm, arn))
    assert _CERT_ARN.match(current_arn), f"ImportCertificate returned {current_arn!r}"

    future_domain = f"{ctx.unique_name('sim2real-later-').rstrip('-').lower()}.example.com"
    future_pem = _self_signed(key, future_domain, now + datetime.timedelta(days=2), not_after)

    def _import_new():
        resp = acm.import_certificate(Certificate=future_pem, PrivateKey=key_pem, Tags=tag)
        ctx.on_cleanup(lambda arn=resp["CertificateArn"]: _delete_certificate(acm, arn))
        return resp

    expected = ("ValidationException", (
        "The certificate is valid in the future. "
        "You can Import a certificate only during its validity period."
    ))
    fresh = _refusal(_import_new)
    assert fresh == expected, f"importing a not-yet-valid certificate answered {fresh!r}"

    over = _refusal(lambda: acm.import_certificate(
        CertificateArn=current_arn, Certificate=future_pem, PrivateKey=key_pem
    ))
    assert over == expected, f"reimporting a not-yet-valid certificate answered {over!r}"

    served = acm.get_certificate(CertificateArn=current_arn)["Certificate"]
    assert served.strip() == current_pem.decode("ascii").strip(), (
        "the refused reimport replaced the certificate the ARN serves"
    )
    detail = acm.describe_certificate(CertificateArn=current_arn)["Certificate"]
    assert (detail["DomainName"], detail["Status"]) == (current_domain, "ISSUED"), (
        f"the existing certificate reads {detail['DomainName']!r} {detail['Status']!r}"
    )

    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 120.0) - 60.0)
    while _listed(acm, current_domain) != [current_arn] and time.monotonic() < deadline:
        time.sleep(2)
    assert _listed(acm, current_domain) == [current_arn], (
        f"the valid import is not listed once under {current_domain!r}"
    )
    assert _listed(acm, future_domain) == [], (
        f"a certificate for the refused import is listed under {future_domain!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
