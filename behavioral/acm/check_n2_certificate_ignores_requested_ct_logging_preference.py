"""n2-certificate-ignores-requested-ct-logging-preference."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "n2-certificate-ignores-requested-ct-logging-preference"
GROUP = "amazon-n2"
SERVICES = ["acm"]


def _forget(acm, arn: str):
    """Cleanup deleting one certificate; only ResourceNotFoundException means it is already gone."""

    def undo() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _issue_request(ctx, acm, host: str, **extra) -> str:
    arn = acm.request_certificate(
        DomainName=host, ValidationMethod="DNS",
        Tags=[{"Key": "sim2real", "Value": CHECK}], **extra,
    )["CertificateArn"]
    ctx.on_cleanup(_forget(acm, arn))
    shape = rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, arn), f"RequestCertificate returned an ARN of unexpected form {arn!r}"
    return arn


def _options_of(acm, arn: str, host: str) -> dict:
    """The certificate's described Options, read once DescribeCertificate knows the request."""
    stop = time.monotonic() + 60.0
    while True:
        try:
            cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            cert = {}
        if cert.get("DomainName") == host and "Options" in cert:
            return {"root": cert.get("RootHierarchyType"), **cert["Options"]}
        if time.monotonic() > stop:
            raise AssertionError(f"DescribeCertificate never described {host!r} with its Options")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Amazon N2 request that asks for CT logging is accepted and described with logging
    DISABLED, like one that asks nothing, while a public certificate is described ENABLED.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-amazon-n2-characteristics.html
    """
    acm = ctx.client("acm")
    stem = ctx.unique_name("sim2real-n2ct").lower()
    asked_host = f"asked.{stem}.example.com"
    silent_host = f"silent.{stem}.example.com"
    public_host = f"public.{stem}.example.com"

    asked = _issue_request(
        ctx, acm, asked_host, RootHierarchyType="N2_AMAZON_MANAGED",
        Options={"CertificateTransparencyLoggingPreference": "ENABLED"},
    )
    silent = _issue_request(ctx, acm, silent_host, RootHierarchyType="N2_AMAZON_MANAGED")
    public = _issue_request(
        ctx, acm, public_host, Options={"CertificateTransparencyLoggingPreference": "ENABLED"},
    )
    assert len({asked, silent, public}) == 3, "three requests for three names shared a certificate"

    asked_opts = _options_of(acm, asked, asked_host)
    silent_opts = _options_of(acm, silent, silent_host)
    public_opts = _options_of(acm, public, public_host)

    assert asked_opts == {
        "root": "N2_AMAZON_MANAGED", "CertificateTransparencyLoggingPreference": "DISABLED",
        "Export": "ENABLED",
    }, f"the N2 certificate that asked for CT logging was described as {asked_opts!r}"
    assert silent_opts == asked_opts, (
        f"the N2 certificate requested without a preference described {silent_opts!r}, "
        f"but the one that asked for logging described {asked_opts!r}"
    )
    assert public_opts == {
        "root": None, "CertificateTransparencyLoggingPreference": "ENABLED", "Export": "DISABLED",
    }, f"the public certificate that asked for CT logging was described as {public_opts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
