"""create-distribution-rejects-alias-certificate-wrong-region-or-pending."""
from __future__ import annotations

import datetime
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "create-distribution-rejects-alias-certificate-wrong-region-or-pending"
GROUP = "certificate-validation"
SERVICES = ["acm", "cloudfront"]

_MANAGED_CACHING_DISABLED = "658327ea-f89d-4fab-a63d-7e88639e58f6"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def expect_error(fn, code: str, message: str) -> None:
    """Call ``fn()``; assert it raises exactly ``(code, message)``. Raises on unexpected success."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        assert err["Code"] == code, f"expected error code {code!r}, got {err['Code']!r}"
        assert err["Message"] == message, f"expected message {message!r}, got {err['Message']!r}"
        return
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _self_signed_pem(host: str) -> tuple[bytes, bytes]:
    """A self-signed RSA-2048 server certificate for ``host`` and its PKCS#8 key, both PEM.

    The key is generated in this process and is not a credential.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _poll_until(probe, predicate, *, timeout_s, interval_s=5.0, description="condition"):
    """Bounded retry that raises on timeout, never returns a stale value silently."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"timed out waiting for {description} after {timeout_s}s (last: {last!r})")


def _wait_distribution_deployed(cf, dist_id, *, timeout_s=900.0, interval_s=10.0) -> str:
    holder = {"etag": ""}

    def probe() -> str:
        r = cf.get_distribution(Id=dist_id)
        holder["etag"] = r["ETag"]
        return r["Distribution"]["Status"]

    _poll_until(probe, lambda s: s == "Deployed", timeout_s=timeout_s, interval_s=interval_s,
                description=f"distribution {dist_id} to reach Deployed")
    return holder["etag"]


def _disable_and_delete_distribution(cf, dist_id) -> None:
    cfg_resp = cf.get_distribution_config(Id=dist_id)
    cfg = cfg_resp["DistributionConfig"]
    etag = cfg_resp["ETag"]
    if cfg.get("Enabled"):
        cfg["Enabled"] = False
        etag = cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=cfg)["ETag"]
    etag = _wait_distribution_deployed(cf, dist_id)
    cf.delete_distribution(Id=dist_id, IfMatch=etag)


def _aliases_in_use(cf) -> set:
    """Every alias held by every distribution this account currently shows."""
    seen = set()
    for page in cf.get_paginator("list_distributions").paginate():
        for item in page["DistributionList"].get("Items", []):
            seen.update(item.get("Aliases", {}).get("Items", []))
    return seen


def _origin(origin_id: str, domain: str) -> dict:
    return {
        "Id": origin_id,
        "DomainName": domain,
        "CustomOriginConfig": {
            "HTTPPort": 80, "HTTPSPort": 443,
            "OriginProtocolPolicy": "https-only",
            "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]},
            "OriginReadTimeout": 30, "OriginKeepaliveTimeout": 5,
        },
    }


def _aliased_distribution_config(*, caller_ref: str, origin_id: str, origin_domain: str,
                                 alias: str, acm_cert_arn: str) -> dict:
    return {
        "CallerReference": caller_ref,
        "Comment": f"sim2real-xsvc-acmcf {alias}",
        "Enabled": False,
        "Origins": {"Quantity": 1, "Items": [_origin(origin_id, origin_domain)]},
        "DefaultCacheBehavior": {
            "TargetOriginId": origin_id,
            "ViewerProtocolPolicy": "redirect-to-https",
            "CachePolicyId": _MANAGED_CACHING_DISABLED,
        },
        "Aliases": {"Quantity": 1, "Items": [alias]},
        "ViewerCertificate": {
            "ACMCertificateArn": acm_cert_arn,
            "SSLSupportMethod": "sni-only",
            "MinimumProtocolVersion": "TLSv1.2_2021",
        },
    }


def _default_cert_distribution_config(*, caller_ref: str, origin_id: str, origin_domain: str) -> dict:
    return {
        "CallerReference": caller_ref,
        "Comment": "sim2real-xsvc-acmcf control",
        "Enabled": False,
        "Origins": {"Quantity": 1, "Items": [_origin(origin_id, origin_domain)]},
        "DefaultCacheBehavior": {
            "TargetOriginId": origin_id,
            "ViewerProtocolPolicy": "redirect-to-https",
            "CachePolicyId": _MANAGED_CACHING_DISABLED,
        },
        "ViewerCertificate": {"CloudFrontDefaultCertificate": True},
    }


_WRONG_CERT = (
    "InvalidViewerCertificate",
    "The specified SSL certificate doesn't exist, isn't in us-east-1 region, isn't valid, or "
    "doesn't include a valid certificate chain.",
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDistribution refuses an alias whose ACM certificate is ISSUED but held outside
    us-east-1, and one in us-east-1 still PENDING_VALIDATION, with the same exact error; neither
    creates a distribution. A distribution with no alias still succeeds.
    """
    acm_foreign = ctx.client("acm")
    acm_east = ctx.client("acm", region="us-east-1")
    cf = ctx.client("cloudfront")

    uid = ctx.unique_name("sim2real-xsvc-acmcf-")
    foreign_host = f"{uid}-foreign.example.com"
    pending_host = f"{uid}-pending.example.com"

    # The certificate under test (1): imported, so ISSUED, outside us-east-1; region is its only defect.
    foreign_cert_pem, foreign_key_pem = _self_signed_pem(foreign_host)
    foreign_arn = acm_foreign.import_certificate(
        Certificate=foreign_cert_pem, PrivateKey=foreign_key_pem,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(_teardown(
        lambda: acm_foreign.delete_certificate(CertificateArn=foreign_arn),
        "ResourceNotFoundException"))
    foreign_region = foreign_arn.split(":")[3]
    assert foreign_region == ctx.region and foreign_region != "us-east-1", (
        f"the certificate under test must be held in {ctx.region!r}, outside us-east-1; its "
        f"ARN region is {foreign_region!r}"
    )
    foreign_status = acm_foreign.describe_certificate(CertificateArn=foreign_arn)["Certificate"]["Status"]
    assert foreign_status == "ISSUED", (
        f"the imported certificate under test must be ISSUED before the refused call; got {foreign_status!r}"
    )

    # The certificate under test (2): requested in us-east-1, left unvalidated so it stays pending.
    pending_arn = acm_east.request_certificate(
        DomainName=pending_host, ValidationMethod="DNS",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(_teardown(
        lambda: acm_east.delete_certificate(CertificateArn=pending_arn),
        "ResourceNotFoundException"))
    pending_status = acm_east.describe_certificate(CertificateArn=pending_arn)["Certificate"]["Status"]
    assert pending_status == "PENDING_VALIDATION", (
        f"the certificate under test must still be PENDING_VALIDATION before the refused call; "
        f"got {pending_status!r}"
    )

    before_aliases = _aliases_in_use(cf)
    assert foreign_host not in before_aliases and pending_host not in before_aliases, (
        "the aliases under test must be unused before this check creates anything; "
        f"found in {before_aliases!r}"
    )

    expect_error(lambda: cf.create_distribution(DistributionConfig=_aliased_distribution_config(
        caller_ref=ctx.unique_name("sim2real-xsvc-acmcf-cr1-"), origin_id="origin1",
        origin_domain=f"{uid}-origin1.example.com", alias=foreign_host,
        acm_cert_arn=foreign_arn,
    )), *_WRONG_CERT)

    expect_error(lambda: cf.create_distribution(DistributionConfig=_aliased_distribution_config(
        caller_ref=ctx.unique_name("sim2real-xsvc-acmcf-cr2-"), origin_id="origin2",
        origin_domain=f"{uid}-origin2.example.com", alias=pending_host,
        acm_cert_arn=pending_arn,
    )), *_WRONG_CERT)

    after_aliases = _aliases_in_use(cf)
    assert foreign_host not in after_aliases and pending_host not in after_aliases, (
        "both refused CreateDistribution calls must create no distribution; ListDistributions "
        f"now shows {after_aliases!r}"
    )
    foreign_after = acm_foreign.describe_certificate(CertificateArn=foreign_arn)["Certificate"]
    assert foreign_after["InUseBy"] == [], (
        f"the refused certificate must not become InUseBy anything; got {foreign_after['InUseBy']!r}"
    )
    assert foreign_after["Status"] == "ISSUED", (
        f"a refused attach must not move the imported certificate's state; got {foreign_after['Status']!r}"
    )
    pending_after = acm_east.describe_certificate(CertificateArn=pending_arn)["Certificate"]
    assert pending_after["Status"] == "PENDING_VALIDATION", (
        f"a refused attach must not move the certificate's state; got {pending_after['Status']!r}"
    )

    # POSITIVE CONTROL: the same setup with nothing broken — no alias, no ACM certificate — succeeds.
    dist = cf.create_distribution(DistributionConfig=_default_cert_distribution_config(
        caller_ref=ctx.unique_name("sim2real-xsvc-acmcf-cr3-"), origin_id="origin3",
        origin_domain=f"{uid}-origin3.example.com",
    ))["Distribution"]
    dist_id = dist["Id"]
    ctx.on_cleanup(_teardown(lambda: _disable_and_delete_distribution(cf, dist_id), "NoSuchDistribution"))
    saved = cf.get_distribution_config(Id=dist_id)["DistributionConfig"]
    assert saved["ViewerCertificate"]["CloudFrontDefaultCertificate"] is True, (
        f"the control distribution must hold the default certificate; got {saved['ViewerCertificate']!r}"
    )
    assert saved.get("Aliases", {}).get("Quantity", 0) == 0, (
        f"the control distribution must hold no alias; got {saved.get('Aliases')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
