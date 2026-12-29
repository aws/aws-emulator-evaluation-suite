"""request-certificate-san-label-over-63-octets-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-certificate-san-label-over-63-octets-rejected"
GROUP = "validation"
SERVICES = ["acm"]

_EVERY_KEY = ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096",
              "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"]

# The SAN list member's model constraints, as the service's request validation reports them.
_SAN_CONSTRAINT = (
    "1 validation error detected: Value of the input at 'subjectAlternativeNames' failed to "
    "satisfy constraint: Member must satisfy constraint: [Member must have length less than or "
    "equal to 253, Member must have length greater than or equal to 1, Member must satisfy "
    r"regular expression pattern: (\*\.)?(((?!-)[A-Za-z0-9-]{0,62}[A-Za-z0-9])\.)+"
    r"((?!-)[A-Za-z0-9-]{1,62}[A-Za-z0-9]), Member must not be null]"
)


def _delete_later(acm, arn):
    """Cleanup for one certificate; ResourceNotFoundException means it is already gone."""
    def run_delete() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return run_delete


def _rejection(acm, attempt):
    """What RequestCertificate refuses ``attempt`` with; if it issues one, delete it and fail."""
    try:
        arn = attempt()["CertificateArn"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    _delete_later(acm, arn)()
    raise AssertionError("a SAN with a 64-octet label was accepted")


def _inventory(acm) -> tuple[set, set]:
    """(ARNs, names) carried by the Region's certificate summaries, all pages."""
    keys, found = set(), set()
    for page in acm.get_paginator("list_certificates").paginate(
        Includes={"keyTypes": _EVERY_KEY}
    ):
        for entry in page["CertificateSummaryList"]:
            keys.add(entry["CertificateArn"])
            found.add(entry.get("DomainName"))
            found.update(entry.get("SubjectAlternativeNameSummaries", []))
    return keys, found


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """No label of a subject alternative name exceeds 63 octets: a 63-octet label is accepted
    and stored, a 64-octet label in an otherwise short name is refused and creates nothing.
    """
    acm = ctx.client("acm")
    marker = [{"Key": "sim2real", "Value": CHECK}]
    zone = ctx.unique_name("sim2real-") + ".example.com"
    label_63 = "l" * 63 + "." + zone
    label_64 = "m" * 64 + "." + zone

    kept = acm.request_certificate(
        DomainName=zone, SubjectAlternativeNames=[zone, label_63], ValidationMethod="DNS",
        Tags=marker,
    )["CertificateArn"]
    ctx.on_cleanup(_delete_later(acm, kept))
    shape = rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, kept), f"the request returned ARN {kept!r}"

    got = _rejection(acm, lambda: acm.request_certificate(
        DomainName=zone, SubjectAlternativeNames=[zone, label_64], ValidationMethod="DNS",
        Tags=marker,
    ))
    assert got == ("ValidationException", _SAN_CONSTRAINT), (
        f"a SAN with a 64-octet label was refused with {got!r}"
    )

    detail = _details(ctx, acm, kept)
    assert detail["SubjectAlternativeNames"] == [zone, label_63], (
        f"the accepted certificate stores {detail['SubjectAlternativeNames']!r}"
    )

    left = ctx.time_left()
    until = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60)))
    keys, names = _inventory(acm)
    while kept not in keys:
        assert time.monotonic() < until, "the accepted certificate never reached the listing"
        time.sleep(2)
        keys, names = _inventory(acm)
    assert label_64 not in names, "the refused 64-octet-label name is listed on a certificate"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
