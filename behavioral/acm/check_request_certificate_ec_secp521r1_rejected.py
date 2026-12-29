"""request-certificate-ec-secp521r1-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'request-certificate-ec-secp521r1-rejected'
GROUP = 'key-algorithm'
SERVICES = ['acm']

# ListCertificates shows only some key types unless asked for each one.
_EVERY_KEY_TYPE = [
    "RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096",
    "EC_prime256v1", "EC_secp384r1", "EC_secp521r1",
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless it is ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, ready, what: str):
    """Poll ``read()`` until ``ready(value)``; raise naming ``what`` once the deadline passes."""
    deadline = time.monotonic() + min(120.0, max(10.0, (ctx.time_left() or 900.0) - 60))
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle; last read {value!r}")
        time.sleep(2)


def _listed_for(ctx, acm, domain: str) -> set:
    """Every certificate ARN ListCertificates shows for ``domain``, whatever its key type."""
    arns, token = set(), None
    while True:
        args = {"Includes": {"keyTypes": _EVERY_KEY_TYPE}}
        if token:
            args["NextToken"] = token
        page = acm.list_certificates(**args)
        for summary in page["CertificateSummaryList"]:
            if summary.get("DomainName") == domain:
                arns.add(summary["CertificateArn"])
        token = page.get("NextToken")
        if not token:
            return arns
        if (ctx.time_left() or 900.0) < 30:
            raise AssertionError("no time left to finish paging ListCertificates")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RequestCertificate refuses the import-only EC_secp521r1 curve with ValidationException and
    creates nothing, while the same request with EC_secp384r1 issues an EC-secp384r1 certificate.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-certificate-characteristics.html
    """
    acm = ctx.client("acm")
    domain = ctx.unique_name("sim2real-p521-").lower() + ".example.org"
    labels = [{"Key": "sim2real", "Value": CHECK}]

    accepted = acm.request_certificate(
        DomainName=domain, ValidationMethod="DNS", KeyAlgorithm="EC_secp384r1", Tags=labels,
    )["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda a=accepted: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}",
        accepted,
    ), f"EC_secp384r1 certificate ARN has an unexpected form: {accepted!r}"

    try:
        stray = acm.request_certificate(
            DomainName=domain, ValidationMethod="DNS", KeyAlgorithm="EC_secp521r1", Tags=labels,
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(_teardown(
            lambda a=stray["CertificateArn"]: acm.delete_certificate(CertificateArn=a),
            "ResourceNotFoundException"))
        raise AssertionError(f"EC_secp521r1 was accepted on a request: {stray!r}")
    want = (
        "ValidationException",
        f"Encryption Algorithm EC_secp521r1 is not supported in {ctx.region} region",
    )
    assert got == want, f"EC_secp521r1 request gave {got!r}, expected {want!r}"

    detail = _wait(
        ctx,
        lambda: acm.describe_certificate(CertificateArn=accepted)["Certificate"],
        lambda d: "KeyAlgorithm" in d and "DomainName" in d,
        "the EC_secp384r1 certificate's details",
    )
    assert detail["KeyAlgorithm"] == "EC-secp384r1", (
        f"accepted certificate reports KeyAlgorithm {detail['KeyAlgorithm']!r}, expected EC-secp384r1"
    )
    assert detail["DomainName"] == domain, f"accepted certificate names {detail['DomainName']!r}"
    assert detail["Status"] == "PENDING_VALIDATION", (
        f"accepted certificate is {detail['Status']!r}, expected PENDING_VALIDATION"
    )

    listed = _wait(ctx, lambda: _listed_for(ctx, acm, domain), lambda s: accepted in s,
                   "the listing of the accepted certificate")
    assert listed == {accepted}, (
        f"{len(listed)} certificate(s) list for the domain; only the EC_secp384r1 one should"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
