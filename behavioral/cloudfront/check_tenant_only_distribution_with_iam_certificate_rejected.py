"""tenant-only-distribution-with-iam-certificate-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tenant-only-distribution-with-iam-certificate-rejected"
GROUP = "multi-tenant-distribution"
SERVICES = ["cloudfront"]

#: CloudFront is a global service whose control plane answers in us-east-1.
CF_REGION = "us-east-1"
#: The AWS managed CachingOptimized cache policy.
MANAGED_CACHE_POLICY = "658327ea-f89d-4fab-a63d-7e88639e58f6"
#: An IAM server certificate id of the documented form that names no certificate.
UNKNOWN_IAM_CERT = "ASCAEXAMPLE0EXAMPLE00"
#: The certificate-lookup refusal both connection modes answer for an unknown certificate.
LOOKUP_REFUSAL = (
    400,
    "InvalidViewerCertificate",
    "The specified SSL certificate doesn't exist, isn't in us-east-1 region, isn't valid, or "
    "doesn't include a valid certificate chain.",
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A tenant-only distribution naming an unknown IAM certificate is refused by the certificate
    lookup, exactly as a direct one is, and creates nothing; the default certificate then succeeds.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/distribution-config-options.html
    """
    cf = ctx.client("cloudfront", region=CF_REGION)
    token = ctx.unique_name("sim2real-tiam-").lower()
    iam_cert = {"IAMCertificateId": UNKNOWN_IAM_CERT, "SSLSupportMethod": "sni-only",
                "MinimumProtocolVersion": "TLSv1.2_2021"}

    got = _refusal(ctx, cf, _config(token, iam_cert, tenant_only=True))
    assert got == LOOKUP_REFUSAL, f"tenant-only with an unknown IAM certificate answered {got!r}"

    direct = _refusal(ctx, cf, _config(f"{token}-d", iam_cert, tenant_only=False))
    assert direct == LOOKUP_REFUSAL, f"a direct distribution with the same certificate answered {direct!r}"

    listed = _tenant_only_comments(cf)
    assert token not in listed, "the refused request left a tenant-only distribution behind"

    created = cf.create_distribution(
        DistributionConfig=_config(token, {"CloudFrontDefaultCertificate": True}, tenant_only=True)
    )["Distribution"]
    dist_id = created["Id"]
    ctx.on_cleanup(lambda: _retire_distribution(ctx, cf, dist_id))
    assert re.fullmatch(r"E[0-9A-Z]{10,15}", dist_id), f"distribution id of {len(dist_id)} chars"
    mode = created["DistributionConfig"].get("ConnectionMode")
    assert mode == "tenant-only", f"the control distribution reads ConnectionMode={mode!r}"
    _poll(lambda: token in _tenant_only_comments(cf), bool, _wait_s(ctx),
          "the control distribution listing as tenant-only")


def _config(token: str, viewer_certificate: dict, *, tenant_only: bool) -> dict:
    config = {
        "CallerReference": token,
        "Comment": token,
        "Enabled": True,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "web",
            "DomainName": "origin.example.com",
            "CustomOriginConfig": {"HTTPPort": 80, "HTTPSPort": 443,
                                   "OriginProtocolPolicy": "https-only"},
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "web",
            "ViewerProtocolPolicy": "https-only",
            "CachePolicyId": MANAGED_CACHE_POLICY,
        },
        "ViewerCertificate": viewer_certificate,
    }
    if tenant_only:
        config["ConnectionMode"] = "tenant-only"
    return config


def _refusal(ctx, cf, config: dict) -> tuple:
    """(HTTP status, code, message) of a refused CreateDistribution; an accepted one raises."""
    try:
        made = cf.create_distribution(DistributionConfig=config)["Distribution"]
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"), err.get("Message")
    ctx.on_cleanup(lambda: _retire_distribution(ctx, cf, made["Id"]))
    raise AssertionError(f"CreateDistribution accepted {config['ViewerCertificate']!r}")


def _tenant_only_comments(cf) -> set:
    comments, marker = set(), ""
    while True:
        page = cf.list_distributions_by_connection_mode(ConnectionMode="tenant-only", Marker=marker)
        listing = page["DistributionList"]
        comments.update(d.get("Comment") for d in listing.get("Items") or [])
        marker = listing.get("NextMarker") or ""
        if not listing.get("IsTruncated") or not marker:
            return comments


def _wait_s(ctx, floor: float = 60.0) -> float:
    left = ctx.time_left()
    return max(floor, (left if left is not None else 900.0) - 30.0)


def _poll(read, done, budget_s: float, what: str):
    """Read until done(value) holds; raise naming the last value when budget_s runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _retire_distribution(ctx, cf, dist_id: str) -> None:
    """Disable, wait for Deployed, delete, then read it gone."""
    try:
        got = cf.get_distribution_config(Id=dist_id)
        config, etag = got["DistributionConfig"], got["ETag"]
        if config["Enabled"]:
            config["Enabled"] = False
            cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)
        etag = _poll(lambda: cf.get_distribution(Id=dist_id),
                     lambda r: r["Distribution"]["Status"] == "Deployed",
                     _wait_s(ctx), f"distribution {dist_id} deploying")["ETag"]
        cf.delete_distribution(Id=dist_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchDistribution":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
