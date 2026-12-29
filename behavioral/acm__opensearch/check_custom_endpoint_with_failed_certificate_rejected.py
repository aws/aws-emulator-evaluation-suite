"""custom-endpoint-with-failed-certificate-rejected."""

from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "custom-endpoint-with-failed-certificate-rejected"
GROUP = "custom-endpoint-validation"
SERVICES = ["acm", "opensearch"]

_VERSION = "OpenSearch_2.17"


def _cap(ctx, seconds: float) -> float:
    """``seconds``, cut to what the runner leaves this check minus a margin for teardown."""
    left = ctx.time_left()
    left = 3600.0 if left is None else left
    return max(5.0, min(seconds, left - 120.0))


def _backoff_until(ctx, read, done, cap_s: float, what: str):
    """``read()`` backing off from 2 s to 30 s until ``done(result)``; raises at the deadline."""
    deadline = time.monotonic() + _cap(ctx, cap_s)
    delay = 2.0
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached: last read {result!r}")
        time.sleep(delay)
        delay = min(30.0, delay * 1.5)


def _delete_certificate(acm, arn: str) -> None:
    """Delete the certificate; a not-found certificate is already gone."""
    try:
        acm.delete_certificate(CertificateArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_domain(osc, name: str) -> None:
    """Delete the domain and wait until DescribeDomain no longer finds it."""
    try:
        osc.delete_domain(DomainName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 1500.0
    delay = 2.0
    while True:
        try:
            osc.describe_domain(DomainName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {name} still present after its delete")
        time.sleep(delay)
        delay = min(30.0, delay * 1.5)


def _self_signed(host: str) -> tuple:
    """A P-256 leaf for ``host`` made in this process, as (certificate PEM, key PEM)."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))


def _assert_certificate_arn(ctx, arn: str, op: str) -> None:
    """``arn`` is an ACM certificate ARN of this Region and account with a UUID id."""
    shape = (rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{re.escape(ctx.account)}:certificate/"
             r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    assert re.fullmatch(shape, arn), f"{op} returned a CertificateArn not of this Region and account"


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _dry_run(ctx, osc, name: str, host: str, cert_arn: str) -> dict:
    """A Verbose dry run of a custom endpoint on ``host`` with ``cert_arn``, read to its end."""
    started = osc.update_domain_config(
        DomainName=name, DryRun=True, DryRunMode="Verbose",
        DomainEndpointOptions={"EnforceHTTPS": True, "CustomEndpointEnabled": True,
                               "CustomEndpoint": host, "CustomEndpointCertificateArn": cert_arn})
    run_id = started["DryRunProgressStatus"]["DryRunId"]
    assert isinstance(run_id, str) and len(run_id) == 36, f"dry run id {run_id!r}"
    return _backoff_until(
        ctx, lambda: osc.describe_dry_run_progress(DomainName=name, DryRunId=run_id),
        lambda r: r["DryRunProgressStatus"]["DryRunStatus"] in ("succeeded", "failed"),
        600.0, f"the end of dry run {run_id}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateDomainConfig naming a custom endpoint certificate that ACM failed to issue is refused
    with ValidationException, as a dry run and as a real change, while the dry run with an issued
    certificate succeeds, and the domain's endpoint options stay unchanged.
    """
    acm = ctx.client("acm")
    osc = ctx.client("opensearch")
    name = ctx.unique_name("sim2real-ace")
    host = f"{name}.example.com"

    pem, key_pem = _self_signed(host)
    issued = acm.import_certificate(Certificate=pem, PrivateKey=key_pem,
                                    Tags=[{"Key": "sim2real", "Value": name}])["CertificateArn"]
    ctx.on_cleanup(lambda a=issued: _delete_certificate(acm, a))
    _assert_certificate_arn(ctx, issued, "ImportCertificate")
    pending = acm.request_certificate(DomainName=host, ValidationMethod="DNS",
                                      Tags=[{"Key": "sim2real", "Value": name}])["CertificateArn"]
    ctx.on_cleanup(lambda a=pending: _delete_certificate(acm, a))
    _assert_certificate_arn(ctx, pending, "RequestCertificate")
    status = _backoff_until(ctx, lambda: acm.describe_certificate(CertificateArn=issued)
                            ["Certificate"].get("Status"), bool, 120.0, "the imported status")
    assert status == "ISSUED", f"the imported certificate reads {status!r}"
    osc.create_domain(
        DomainName=name, EngineVersion=_VERSION,
        ClusterConfig={"InstanceType": "t3.small.search", "InstanceCount": 1},
        EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
        TagList=[{"Key": "sim2real", "Value": name}])
    ctx.on_cleanup(lambda n=name: _drop_domain(osc, n))
    _backoff_until(ctx, lambda: osc.describe_domain(DomainName=name)["DomainStatus"],
                   lambda s: s.get("Created") and s.get("Processing") is False
                   and s.get("Endpoint"), 2400.0, f"domain {name} active")

    # ACM cannot validate a name under a reserved example domain, so the request ends FAILED.
    failed = _backoff_until(ctx, lambda: acm.describe_certificate(CertificateArn=pending)
                            ["Certificate"].get("Status"),
                            lambda v: v not in (None, "PENDING_VALIDATION"), 600.0,
                            "the requested certificate leaving PENDING_VALIDATION")
    assert failed == "FAILED", f"the requested certificate ended {failed!r}"

    control = _dry_run(ctx, osc, name, host, issued)["DryRunProgressStatus"]
    assert (control["DryRunStatus"], control.get("ValidationFailures") or []) == ("succeeded", []), (
        f"the dry run with the issued certificate ended {control!r}")

    failed_endpoint = {"EnforceHTTPS": True, "CustomEndpointEnabled": True,
                       "CustomEndpoint": host, "CustomEndpointCertificateArn": pending}
    want = ("ValidationException", f"Certificate {pending} is not ISSUED. Current status is "
            "FAILED. Please provide a valid certificate.")
    got = _refusal(lambda: osc.update_domain_config(
        DomainName=name, DryRun=True, DryRunMode="Verbose", DomainEndpointOptions=failed_endpoint))
    assert got == want, f"the dry run naming the failed certificate answered {got!r}"
    got = _refusal(lambda: osc.update_domain_config(
        DomainName=name, DomainEndpointOptions=failed_endpoint))
    assert got == want, f"the change naming the failed certificate answered {got!r}"

    options = osc.describe_domain(DomainName=name)["DomainStatus"]["DomainEndpointOptions"]
    assert not options.get("CustomEndpointEnabled") and "CustomEndpoint" not in options, (
        f"after the refused change the endpoint options read {options!r}")
    pending_change = osc.describe_domain_config(
        DomainName=name)["DomainConfig"]["DomainEndpointOptions"]["Options"]
    assert not pending_change.get("CustomEndpointEnabled"), (
        f"after the refused change the domain config holds {pending_change!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
