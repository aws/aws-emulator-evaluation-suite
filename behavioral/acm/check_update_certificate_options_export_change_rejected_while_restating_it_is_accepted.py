"""update-certificate-options-export-change-rejected-while-restating-it-is-accepted."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-certificate-options-export-change-rejected-while-restating-it-is-accepted"
GROUP = "options"
SERVICES = ["acm"]

_FROZEN = "Export option for certificates cannot be updated"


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


def _request(acm, **params) -> str:
    """RequestCertificate with DNS validation, waiting out a throttle a bounded number of times."""
    for attempt in range(6):
        try:
            return acm.request_certificate(ValidationMethod="DNS", **params)["CertificateArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    raise AssertionError("unreachable")


def _shaped(ctx, arn: str) -> None:
    """Assert ``arn`` is an ACM certificate ARN of the run's own Region and account."""
    form = (rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{re.escape(str(ctx.account))}:certificate/"
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    assert re.fullmatch(form, arn), f"RequestCertificate returned {arn!r}, not a certificate ARN"


def _export(acm, arn: str) -> str:
    """The certificate's Options.Export, polling until a new certificate reads with it set."""
    cert: dict = {}
    for attempt in range(10):
        try:
            cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        else:
            if "Export" in cert.get("Options", {}):
                return cert["Options"]["Export"]
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    raise AssertionError(f"the certificate never read with Options.Export; last keys {sorted(cert)!r}")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Options.Export is fixed at request time: switching it either way is a ValidationException
    that leaves the option as it was, while restating the current value is accepted.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_UpdateCertificateOptions.html
    """
    acm = ctx.client("acm")
    stem = ctx.unique_name("sim2real-expopt-").rstrip("-").lower()
    labels = [{"Key": "sim2real", "Value": CHECK}]

    n2 = _request(acm, DomainName=f"{stem}-n2.example.com", RootHierarchyType="N2_AMAZON_MANAGED",
                  Tags=labels)
    ctx.on_cleanup(_teardown(lambda a=n2: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    _shaped(ctx, n2)
    plain = _request(acm, DomainName=f"{stem}-std.example.com", Tags=labels)
    ctx.on_cleanup(_teardown(lambda a=plain: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    _shaped(ctx, plain)

    start = {"n2": _export(acm, n2), "plain": _export(acm, plain)}
    assert start == {"n2": "ENABLED", "plain": "DISABLED"}, (
        f"Export as requested reads {start!r}"
    )

    for arn, current in ((n2, "ENABLED"), (plain, "DISABLED")):
        acm.update_certificate_options(CertificateArn=arn, Options={"Export": current})

    flip = {"ENABLED": "DISABLED", "DISABLED": "ENABLED"}
    for label, arn, current in (("n2", n2, "ENABLED"), ("plain", plain, "DISABLED")):
        got = _refusal(lambda a=arn, c=current: acm.update_certificate_options(
            CertificateArn=a, Options={"Export": flip[c]}))
        assert got == ("ValidationException", _FROZEN), (
            f"switching the {label} certificate's Export from {current} was refused with {got!r}"
        )

    end = {"n2": _export(acm, n2), "plain": _export(acm, plain)}
    assert end == start, f"after the refused switches Export reads {end!r}, expected {start!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
