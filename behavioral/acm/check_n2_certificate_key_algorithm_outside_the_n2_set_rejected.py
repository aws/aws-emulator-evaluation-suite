"""n2-certificate-key-algorithm-outside-the-n2-set-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "n2-certificate-key-algorithm-outside-the-n2-set-rejected"
GROUP = "amazon-n2"
SERVICES = ["acm"]

_STATUSES = ["PENDING_VALIDATION", "ISSUED", "INACTIVE", "EXPIRED", "VALIDATION_TIMED_OUT", "REVOKED", "FAILED"]
_KEY_TYPES = ["RSA_2048", "RSA_3072"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ask(ctx, acm, name: str, hierarchy: str, algorithm: str):
    """RequestCertificate for an Amazon N2 name: the ARN, or the (code, message) it is refused with."""
    try:
        arn = acm.request_certificate(
            DomainName=name, ValidationMethod="DNS", RootHierarchyType=hierarchy, KeyAlgorithm=algorithm,
            Options={"Export": "DISABLED"}, Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["CertificateArn"]
    except ClientError as exc:
        return None, (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    ctx.on_cleanup(_teardown(lambda a=arn: acm.delete_certificate(CertificateArn=a), "ResourceNotFoundException"))
    return arn, None


def _described(ctx, acm, arn: str, *fields: str) -> dict:
    """DescribeCertificate, retried while a fresh request is unreadable or its record lacks ``fields``."""
    deadline = time.monotonic() + 60
    attempt = 0
    while True:
        try:
            cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
            if all(f in cert for f in fields):
                return cert
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline or (ctx.time_left() or 900.0) < 45:
            raise AssertionError(f"the accepted certificate never described with {fields!r}")
        time.sleep(min(0.5 * 2 ** attempt, 2.0))
        attempt += 1


def _n2_listing(ctx, acm, hierarchy: str) -> dict[str, str | None]:
    """ARN to DomainName for every certificate ListCertificates returns under the N2 ``hierarchy``
    filter, across all statuses, the requested key types and all pages."""
    out = {}
    pages = acm.get_paginator("list_certificates").paginate(
        RootHierarchyTypes=[hierarchy], CertificateStatuses=_STATUSES, Includes={"keyTypes": _KEY_TYPES},
    )
    for page in pages:
        out.update({c["CertificateArn"]: c.get("DomainName") for c in page["CertificateSummaryList"]})
        if (ctx.time_left() or 900.0) < 30:
            raise AssertionError("ran out of time paging ListCertificates")
    return out


def _listing_with(ctx, acm, hierarchy: str, arn: str) -> dict[str, str | None]:
    """The ``hierarchy`` listing once it shows ``arn``, polled while a fresh request is not yet listed."""
    deadline = time.monotonic() + 120
    while True:
        listed = _n2_listing(ctx, acm, hierarchy)
        if arn in listed:
            return listed
        if time.monotonic() > deadline or (ctx.time_left() or 900.0) < 45:
            raise AssertionError(f"the accepted {hierarchy} certificate never appeared in its hierarchy listing")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Amazon N2 request with RSA_3072 is refused for its root hierarchy and lists nothing, while
    the same request with RSA_2048 is accepted, describes that hierarchy and key, and lists under it.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-amazon-n2-characteristics.html
    """
    acm = ctx.client("acm")
    zone = f"{ctx.unique_name('sim2real-n2key').lower()}.example.com"
    refused_name = f"rsa3072.{zone}"

    for hierarchy in ("N2_AMAZON_MANAGED", "N2_SFG2_AMAZON_MANAGED"):
        arn, got = _ask(ctx, acm, refused_name, hierarchy, "RSA_3072")
        assert arn is None, f"{hierarchy} accepted RSA_3072 and created a certificate"
        want = ("ValidationException", f"Key algorithm RSA_3072 is not supported for root hierarchy type {hierarchy}.")
        assert got == want, f"{hierarchy} with RSA_3072 answered {got!r}, expected {want!r}"

    for hierarchy, label in (("N2_AMAZON_MANAGED", "rsa2048"), ("N2_SFG2_AMAZON_MANAGED", "rsa2048-sfg2")):
        control_name = f"{label}.{zone}"
        arn, got = _ask(ctx, acm, control_name, hierarchy, "RSA_2048")
        assert got is None, f"the {hierarchy} request with RSA_2048 was refused: {got!r}"
        form = rf"arn:[\w-]+:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}"
        assert re.fullmatch(form, arn), f"the accepted request returned an ARN of an unexpected form: {arn!r}"
        cert = _described(ctx, acm, arn, "DomainName", "RootHierarchyType", "KeyAlgorithm")
        seen = (cert["DomainName"], cert["RootHierarchyType"], cert["KeyAlgorithm"])
        assert seen == (control_name, hierarchy, "RSA-2048"), f"the {hierarchy} control describes as {seen!r}"

        listed = _listing_with(ctx, acm, hierarchy, arn)
        assert listed[arn] == control_name, f"the {hierarchy} control lists under {listed[arn]!r}"
        stray = [a for a, name in listed.items() if name == refused_name]
        assert stray == [], f"{len(stray)} {hierarchy} certificate(s) exist for the refused name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
