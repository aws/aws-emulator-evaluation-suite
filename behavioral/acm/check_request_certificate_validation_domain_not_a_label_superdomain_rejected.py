"""request-certificate-validation-domain-not-a-label-superdomain-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'request-certificate-validation-domain-not-a-label-superdomain-rejected'
GROUP = 'domain-validation'
SERVICES = ['acm']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it raises unless the delete failed as not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _domains_listed(ctx, acm, domain: str) -> set:
    """ARNs ListCertificates shows for ``domain``, read across every page."""
    seen, token = set(), None
    while True:
        page = acm.list_certificates(**({"NextToken": token} if token else {}))
        seen.update(
            s["CertificateArn"] for s in page["CertificateSummaryList"]
            if s.get("DomainName") == domain
        )
        token = page.get("NextToken")
        if not token:
            return seen
        if (ctx.time_left() or 900.0) < 30:
            raise AssertionError("time ran out while paging ListCertificates")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ValidationDomain must be the name or a superdomain on a label boundary: a subdomain and a
    bare string suffix are refused with InvalidDomainValidationOptionsException; the parent passes.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_DomainValidationOption.html
    """
    acm = ctx.client("acm")
    parent = ctx.unique_name("sim2real-vd-").lower() + ".example.net"
    domain = "www." + parent
    labels = [{"Key": "sim2real", "Value": CHECK}]

    def request(validation_domain: str):
        return acm.request_certificate(
            DomainName=domain, ValidationMethod="DNS", Tags=labels,
            DomainValidationOptions=[
                {"DomainName": domain, "ValidationDomain": validation_domain}
            ],
        )

    good = request(parent)["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda a=good: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}", good
    ), f"accepted certificate ARN has an unexpected form: {good!r}"

    # A subdomain of the name, and a string that ends the name without starting at a label.
    suffix_only = parent.split("-", 1)[1]
    for refused in ("deep." + domain, suffix_only):
        try:
            stray = request(refused)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        else:
            ctx.on_cleanup(_teardown(
                lambda a=stray["CertificateArn"]: acm.delete_certificate(CertificateArn=a),
                "ResourceNotFoundException"))
            raise AssertionError(f"ValidationDomain {refused!r} was accepted: {stray!r}")
        want = (
            "InvalidDomainValidationOptionsException",
            f"The validation domain, {refused}, must be a superdomain of the requested domain, "
            f"{domain}.",
        )
        assert got == want, f"ValidationDomain {refused!r} gave {got!r}, expected {want!r}"

    deadline = time.monotonic() + min(120.0, max(10.0, (ctx.time_left() or 900.0) - 60))
    while True:
        listed = _domains_listed(ctx, acm, domain)
        if good in listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted certificate never listed; {len(listed)} did")
        time.sleep(2)
    assert listed == {good}, (
        f"{len(listed)} certificate(s) list for the name; only the one with the parent should"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
