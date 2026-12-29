"""request-certificate-san-over-253-octets-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-certificate-san-over-253-octets-rejected"
GROUP = "validation"
SERVICES = ["acm"]

_ALGORITHMS = ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096",
               "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"]

# The SAN list member's model constraints, as the service's request validation reports them.
_SAN_CONSTRAINT = (
    "1 validation error detected: Value of the input at 'subjectAlternativeNames' failed to "
    "satisfy constraint: Member must satisfy constraint: [Member must have length less than or "
    "equal to 253, Member must have length greater than or equal to 1, Member must satisfy "
    r"regular expression pattern: (\*\.)?(((?!-)[A-Za-z0-9-]{0,62}[A-Za-z0-9])\.)+"
    r"((?!-)[A-Za-z0-9-]{1,62}[A-Za-z0-9]), Member must not be null]"
)


def _padded(octets: int, tail: str) -> str:
    """``tail`` prefixed with full labels until the whole name is exactly ``octets`` long."""
    out = tail
    while len(out) < octets:
        gap = octets - len(out) - 1
        assert gap >= 1, f"no label fits in front of {len(out)} octets to reach {octets}"
        out = "s" * min(63, gap) + "." + out
    assert len(out) == octets, f"{len(out)} octets built, {octets} wanted"
    return out


def _forget(acm, arn):
    """A cleanup deleting ``arn``, done once ACM reports it unknown."""
    def go() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return go


def _error_of(acm, send):
    """The (code, message) RequestCertificate answers; an accepted request is removed and raises."""
    try:
        arn = send()["CertificateArn"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    _forget(acm, arn)()
    raise AssertionError("RequestCertificate accepted a 254-octet subject alternative name")


def _listed(acm) -> tuple[set, set]:
    """(ARNs, names) of every certificate summary, across every page."""
    ids, seen = set(), set()
    for page in acm.get_paginator("list_certificates").paginate(
        Includes={"keyTypes": _ALGORITHMS}
    ):
        for item in page["CertificateSummaryList"]:
            ids.add(item["CertificateArn"])
            seen.add(item.get("DomainName"))
            seen.update(item.get("SubjectAlternativeNameSummaries", []))
    return ids, seen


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
    """A subject alternative name holds at most 253 octets: a 253-octet SAN is stored as sent,
    a 254-octet one is refused and creates no certificate.
    """
    acm = ctx.client("acm")
    owner = [{"Key": "sim2real", "Value": CHECK}]
    first = ctx.unique_name("sim2real-") + ".example.com"
    longest = _padded(253, first)
    too_long = _padded(254, "z" + first)

    accepted = acm.request_certificate(
        DomainName=first, SubjectAlternativeNames=[first, longest], ValidationMethod="DNS",
        Tags=owner,
    )["CertificateArn"]
    ctx.on_cleanup(_forget(acm, accepted))
    shape = rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, accepted), f"the request returned ARN {accepted!r}"

    got = _error_of(acm, lambda: acm.request_certificate(
        DomainName=first, SubjectAlternativeNames=[first, too_long], ValidationMethod="DNS",
        Tags=owner,
    ))
    assert got == ("ValidationException", _SAN_CONSTRAINT), (
        f"a 254-octet subject alternative name was refused with {got!r}"
    )

    stored = _details(ctx, acm, accepted)
    assert stored["SubjectAlternativeNames"] == [first, longest], (
        f"the 253-octet SAN certificate stores {stored['SubjectAlternativeNames']!r}"
    )
    lengths = [len(n) for n in stored["SubjectAlternativeNames"]]
    assert lengths == [len(first), 253], f"stored SAN lengths are {lengths!r}"

    left = ctx.time_left()
    stop = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60)))
    ids, names = _listed(acm)
    while accepted not in ids:
        assert time.monotonic() < stop, "the accepted certificate never reached the listing"
        time.sleep(2)
        ids, names = _listed(acm)
    assert too_long not in names, "the refused 254-octet name is listed on a certificate"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
