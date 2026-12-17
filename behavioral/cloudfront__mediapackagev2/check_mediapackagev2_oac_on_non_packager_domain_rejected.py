"""mediapackagev2-oac-on-non-packager-domain-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mediapackagev2-oac-on-non-packager-domain-rejected"
GROUP = "origin-access-control"
SERVICES = ["cloudfront", "mediapackagev2"]

_RETIRE_BUDGET_S = 1500
_ORIGIN_ID = "oac-origin"
_REFUSAL = (
    "IllegalOriginAccessConfiguration",
    "Illegal configuration: The origin type and OAC origin type differ",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settled(cf, dist_id: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        status = cf.get_distribution(Id=dist_id)["Distribution"]["Status"]
        if status == "Deployed" or time.monotonic() > deadline:
            return status
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _remove_distribution(cf, dist_id: str) -> None:
    """Wait out the (disabled) distribution's deployment, then delete it."""
    got = cf.get_distribution_config(Id=dist_id)
    config, etag = got["DistributionConfig"], got["ETag"]
    if config["Enabled"]:
        config["Enabled"] = False
        etag = cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)["ETag"]
    status = _settled(cf, dist_id, _RETIRE_BUDGET_S)
    if status != "Deployed":
        raise AssertionError(f"distribution still {status!r}; left undeleted")
    cf.delete_distribution(Id=dist_id, IfMatch=etag)


def _remove_oac(cf, oac_id: str) -> None:
    etag = cf.get_origin_access_control(Id=oac_id)["ETag"]
    cf.delete_origin_access_control(Id=oac_id, IfMatch=etag)


def _config(reference: str, domain: str, oac_id: str) -> dict:
    return {
        "CallerReference": reference,
        "Comment": reference,
        "Enabled": False,
        "PriceClass": "PriceClass_100",
        "Origins": {"Quantity": 1, "Items": [{
            "Id": _ORIGIN_ID,
            "DomainName": domain,
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
                "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]},
            },
            "OriginAccessControlId": oac_id,
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": _ORIGIN_ID,
            "ViewerProtocolPolicy": "https-only",
            "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
            "MinTTL": 0,
        },
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDistribution refuses a mediapackagev2-type OAC on an origin whose domain is not a
    MediaPackage v2 egress domain, creating nothing, and accepts the same OAC on the egress domain.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-restricting-access-to-mediapackage.html
    """
    cf = ctx.client("cloudfront")
    mp = ctx.client("mediapackagev2")
    s3 = ctx.client("s3")

    group = ctx.unique_name("sim2real-xsvc-cfmpd-g-")
    egress = mp.create_channel_group(ChannelGroupName=group, Tags={"sim2real": CHECK})["EgressDomain"]
    ctx.on_cleanup(_teardown(lambda: mp.delete_channel_group(ChannelGroupName=group),
                             "ResourceNotFoundException"))

    bucket = ctx.unique_name("sim2real-xsvc-cfmpd-b-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    bucket_domain = f"{bucket}.s3.{ctx.region}.amazonaws.com"

    oac_id = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": ctx.unique_name("sim2real-xsvc-cfmpd-oac-"),
        "Description": "sim2real packager-typed oac",
        "OriginAccessControlOriginType": "mediapackagev2",
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _remove_oac(cf, oac_id), "NoSuchOriginAccessControl"))

    refused_ref = ctx.unique_name("sim2real-xsvc-cfmpd-r-")
    try:
        accepted = cf.create_distribution(DistributionConfig=_config(refused_ref, bucket_domain, oac_id))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        wrong_id = accepted["Distribution"]["Id"]
        ctx.on_cleanup(_teardown(lambda: _remove_distribution(cf, wrong_id), "NoSuchDistribution"))
        raise AssertionError(f"a packager-typed OAC on {bucket_domain!r} was accepted")
    assert got == _REFUSAL, f"refusal was {got!r}, want {_REFUSAL!r}"

    control_ref = ctx.unique_name("sim2real-xsvc-cfmpd-ok-")
    made = cf.create_distribution(DistributionConfig=_config(control_ref, egress, oac_id))["Distribution"]
    ctx.on_cleanup(_teardown(lambda: _remove_distribution(cf, made["Id"]), "NoSuchDistribution"))
    held = cf.get_distribution_config(Id=made["Id"])["DistributionConfig"]["Origins"]["Items"][0]
    assert (held["DomainName"], held["OriginAccessControlId"]) == (egress, oac_id), (
        f"the accepted origin reads back as {held['DomainName']!r} with OAC "
        f"{held['OriginAccessControlId']!r}"
    )

    listed = []
    for page in cf.get_paginator("list_distributions").paginate():
        listed += [d["Comment"] for d in page["DistributionList"].get("Items", [])]
    assert control_ref in listed, "the accepted distribution is missing from the listing"
    assert refused_ref not in listed, "the refused request left a distribution behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
