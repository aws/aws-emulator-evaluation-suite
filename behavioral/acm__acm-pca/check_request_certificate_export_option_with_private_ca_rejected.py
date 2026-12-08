"""request-certificate-export-option-with-private-ca-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-certificate-export-option-with-private-ca-rejected"
GROUP = "data-plane"
SERVICES = ["acm", "acm-pca"]

_ROOT_TEMPLATE = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_MIN_DELETION_DAYS = 7
_EXPORT_OPTION_UNSUPPORTED = (
    "ValidationException",
    "One or more of the options specified in the request are not supported for "
    "PRIVATE certificate types.",
)


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not reached within {timeout_s}s; last observed {last!r}")


def _expect_error(fn, code, message):
    """Assert fn() raises exactly (code, message); an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {(code, message)!r}, but the call succeeded: {result!r}")


def _describe_ca(pca, ca_arn):
    return pca.describe_certificate_authority(CertificateAuthorityArn=ca_arn)["CertificateAuthority"]


def _teardown_ca(pca, ca_arn):
    """Disable an ACTIVE CA, then delete it, polling to an observed DELETED status."""
    deadline = time.monotonic() + 420.0
    last_status = None
    while time.monotonic() < deadline:
        try:
            last_status = _describe_ca(pca, ca_arn).get("Status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if last_status == "DELETED":
            return
        if last_status == "CREATING":
            time.sleep(3)
            continue
        if last_status == "ACTIVE":
            try:
                pca.update_certificate_authority(CertificateAuthorityArn=ca_arn, Status="DISABLED")
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ConcurrentModificationException":
                    raise
            time.sleep(2)
            continue
        try:
            pca.delete_certificate_authority(
                CertificateAuthorityArn=ca_arn, PermanentDeletionTimeInDays=_MIN_DELETION_DAYS,
            )
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in ("InvalidStateException", "ConcurrentModificationException"):
                time.sleep(3)
                continue
            if code == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(
        f"certificate authority {ca_arn} never reached Status=DELETED within 420s "
        f"(last observed {last_status!r})"
    )


def _delete_certificate(acm, cert_arn):
    """Delete a certificate, tolerating only its absence."""
    try:
        acm.delete_certificate(CertificateArn=cert_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _create_root_ca(ctx, pca):
    """Create a ROOT GENERAL_PURPOSE private CA and register its teardown."""
    resp = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": ctx.unique_name("sim2real-behav-expca-").rstrip("-")},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="GENERAL_PURPOSE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ca_arn = resp["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda: _teardown_ca(pca, ca_arn))
    return ca_arn


def _activate_root_ca(pca, ca_arn, *, timeout_s):
    """Install a self-signed root certificate so the CA reaches ACTIVE."""
    _poll_until(
        lambda: _describe_ca(pca, ca_arn), lambda c: c.get("Status") == "PENDING_CERTIFICATE",
        timeout_s=timeout_s, description="CA reaching PENDING_CERTIFICATE",
    )

    def _fetch_csr():
        try:
            return pca.get_certificate_authority_csr(CertificateAuthorityArn=ca_arn).get("Csr")
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("RequestInProgressException", "InvalidStateException"):
                return None
            raise

    csr_pem = _poll_until(
        _fetch_csr, bool, timeout_s=timeout_s, description="GetCertificateAuthorityCsr returning a CSR",
    )
    root_cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn,
        Csr=csr_pem.encode("ascii"),
        SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_ROOT_TEMPLATE,
        Validity={"Value": 3, "Type": "YEARS"},
    )["CertificateArn"]

    def _fetch_root_cert():
        try:
            return pca.get_certificate(CertificateAuthorityArn=ca_arn, CertificateArn=root_cert_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RequestInProgressException":
                return None
            raise

    issued = _poll_until(
        _fetch_root_cert, lambda v: bool(v and v.get("Certificate")), timeout_s=timeout_s,
        description="GetCertificate returning the signed root certificate",
    )
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca_arn, Certificate=issued["Certificate"].encode("ascii")
    )
    _poll_until(
        lambda: _describe_ca(pca, ca_arn), lambda c: c.get("Status") == "ACTIVE",
        timeout_s=timeout_s, description="CA reaching ACTIVE after self-activation",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RequestCertificate against an ACTIVE private CA succeeds without Options, but combined
    with Options Export ENABLED it is refused with ValidationException and mints no certificate,
    since Export applies only to public certificate types."""
    acm = ctx.client("acm")
    pca = ctx.client("acm-pca")
    timeout_s = 240.0

    ca_arn = _create_root_ca(ctx, pca)
    _activate_root_ca(pca, ca_arn, timeout_s=timeout_s)

    control_domain = f"{ctx.unique_name('sim2real-acmexpctl-').lower()}.example.com"
    control_arn = acm.request_certificate(
        DomainName=control_domain,
        ValidationMethod="DNS",
        CertificateAuthorityArn=ca_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(lambda: _delete_certificate(acm, control_arn))

    control_cert = _poll_until(
        lambda: acm.describe_certificate(CertificateArn=control_arn)["Certificate"],
        lambda c: c.get("Status") == "ISSUED",
        timeout_s=timeout_s, description="control certificate reaching ISSUED",
    )
    assert control_cert["Type"] == "PRIVATE", f"expected Type PRIVATE, got {control_cert['Type']!r}"

    rejected_domain = f"{ctx.unique_name('sim2real-acmexprej-').lower()}.example.com"
    _expect_error(
        lambda: acm.request_certificate(
            DomainName=rejected_domain,
            ValidationMethod="DNS",
            CertificateAuthorityArn=ca_arn,
            Options={"Export": "ENABLED"},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        ),
        *_EXPORT_OPTION_UNSUPPORTED,
    )

    pages = acm.get_paginator("list_certificates").paginate()
    domains = {s["DomainName"] for page in pages for s in page["CertificateSummaryList"]}
    assert control_domain in domains, (
        f"the issued control certificate {control_domain!r} is missing from ListCertificates"
    )
    assert rejected_domain not in domains, (
        f"a certificate for {rejected_domain!r} exists although RequestCertificate was refused"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
