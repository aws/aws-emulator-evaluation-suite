"""imported-certificate-prepends-its-common-name-to-the-san-list."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "imported-certificate-prepends-its-common-name-to-the-san-list"
GROUP = "naming"
SERVICES = ["acm"]

_ALL_KEYS = ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096",
             "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"]


def _self_signed(common_name: str, dns_names: list[str]) -> tuple[bytes, bytes]:
    """PEM certificate and key for a throwaway self-signed leaf; no SAN extension when empty."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=2))
        .not_valid_after(now + datetime.timedelta(days=30))
    )
    if dns_names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in dns_names]), critical=False
        )
    cert = builder.sign(key, hashes.SHA256())
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()),
    )


def _remove(acm, arn):
    """Cleanup deleting one imported certificate, tolerating only its absence."""
    def call() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return call


def _summaries(acm, arns: set) -> dict:
    """ListCertificates summaries of ``arns`` among ISSUED certificates, every page read."""
    out = {}
    for page in acm.get_paginator("list_certificates").paginate(
        CertificateStatuses=["ISSUED"], Includes={"keyTypes": _ALL_KEYS}
    ):
        for item in page["CertificateSummaryList"]:
            if item["CertificateArn"] in arns:
                out[item["CertificateArn"]] = item
    return out


def _details(ctx, acm, arn) -> dict:
    """DescribeCertificate once the new certificate's names are published."""
    left = ctx.time_left()
    end = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 60)))
    while True:
        cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
        if cert.get("SubjectAlternativeNames"):
            return cert
        assert time.monotonic() < end, f"no names were published: {sorted(cert)!r}"
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An imported certificate is named by its subject common name even when the SAN extension
    omits it: the CN leads SubjectAlternativeNames ahead of the extension's names, in their order.
    """
    acm = ctx.client("acm")
    label = [{"Key": "sim2real", "Value": CHECK}]
    zone = ctx.unique_name("sim2real-") + ".example.com"
    common = "cn." + zone
    sans = ["first." + zone, "second." + zone]
    only_cn = "solo." + zone

    pem, key = _self_signed(common, sans)
    with_san = acm.import_certificate(
        Certificate=pem, PrivateKey=key, Tags=label
    )["CertificateArn"]
    ctx.on_cleanup(_remove(acm, with_san))
    shape = rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, with_san), f"the import returned ARN {with_san!r}"

    pem2, key2 = _self_signed(only_cn, [])
    cn_only = acm.import_certificate(
        Certificate=pem2, PrivateKey=key2, Tags=label
    )["CertificateArn"]
    ctx.on_cleanup(_remove(acm, cn_only))
    assert re.fullmatch(shape, cn_only), f"the import returned ARN {cn_only!r}"
    assert cn_only != with_san, "the two imports returned one ARN"

    a = _details(ctx, acm, with_san)
    b = _details(ctx, acm, cn_only)
    assert (a["DomainName"], a["Subject"]) == (common, f"CN={common}"), (
        f"with a SAN extension that omits the CN, the name and subject are "
        f"{a['DomainName']!r} {a['Subject']!r}"
    )
    assert a["SubjectAlternativeNames"] == [common, *sans], (
        f"the SAN list reads {a['SubjectAlternativeNames']!r}, expected the CN then the extension"
    )
    assert (b["DomainName"], b["SubjectAlternativeNames"]) == (only_cn, [only_cn]), (
        f"without a SAN extension the certificate reads {b['DomainName']!r} "
        f"{b['SubjectAlternativeNames']!r}"
    )

    left = ctx.time_left()
    stop = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60)))
    listed = _summaries(acm, {with_san, cn_only})
    while len(listed) < 2:
        assert time.monotonic() < stop, f"only {len(listed)} of the two imports were listed"
        time.sleep(2)
        listed = _summaries(acm, {with_san, cn_only})
    names = {arn: listed[arn]["DomainName"] for arn in listed}
    assert names == {with_san: common, cn_only: only_cn}, (
        f"ListCertificates names the two imports {sorted(names.values())!r}"
    )
    summary_sans = listed[with_san].get("SubjectAlternativeNameSummaries")
    assert summary_sans == [common, *sans], f"the listed SAN summary reads {summary_sans!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
