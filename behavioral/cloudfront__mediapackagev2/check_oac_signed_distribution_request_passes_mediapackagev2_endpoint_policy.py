"""oac-signed-distribution-request-passes-mediapackagev2-endpoint-policy."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oac-signed-distribution-request-passes-mediapackagev2-endpoint-policy"
GROUP = "origin-access-control"
SERVICES = ["cloudfront", "mediapackagev2"]

_DEPLOY_BUDGET_S = 1200
_ORIGIN_ID = "packager-endpoint"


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


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _status_of(url: str, verify) -> int | None:
    """The HTTP status a plain GET of ``url`` answers, or None when no answer came back."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=15, context=_tls(verify)) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except (urllib.error.URLError, OSError):
        return None


def _poll_status(url: str, verify, want: int, budget_s: float) -> int | None:
    """Read ``url`` until it answers ``want`` or ``budget_s`` passes; the last status read."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        last = _status_of(url, verify)
        if last == want or time.monotonic() > deadline:
            return last
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 420))


def _wait_deployed(cf, dist_id: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        status = cf.get_distribution(Id=dist_id)["Distribution"]["Status"]
        if status == "Deployed" or time.monotonic() > deadline:
            return status
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _retire_distribution(cf, dist_id: str) -> None:
    """Disable the distribution, wait for that to deploy, then delete it."""
    got = cf.get_distribution_config(Id=dist_id)
    config, etag = got["DistributionConfig"], got["ETag"]
    if config["Enabled"]:
        config["Enabled"] = False
        etag = cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)["ETag"]
    status = _wait_deployed(cf, dist_id, 1500)
    if status != "Deployed":
        raise AssertionError(f"distribution still {status!r} after disabling; not deleted")
    cf.delete_distribution(Id=dist_id, IfMatch=etag)


def _delete_oac(cf, oac_id: str) -> None:
    etag = cf.get_origin_access_control(Id=oac_id)["ETag"]
    cf.delete_origin_access_control(Id=oac_id, IfMatch=etag)


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A viewer GET through a distribution whose MediaPackage v2 origin carries an OAC is signed by
    CloudFront and passes an endpoint policy that admits only that distribution, so the origin
    answers its no-content 404 while the same manifest fetched unsigned is refused with 403.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-restricting-access-to-mediapackage.html
    Reference: https://docs.aws.amazon.com/mediapackage/latest/userguide/endpoints-create.html
    """
    mp = ctx.client("mediapackagev2")
    cf = ctx.client("cloudfront")
    group = ctx.unique_name("sim2real-xsvc-cfmp-g-")
    channel = ctx.unique_name("sim2real-xsvc-cfmp-c-")
    endpoint = ctx.unique_name("sim2real-xsvc-cfmp-e-")

    egress = mp.create_channel_group(ChannelGroupName=group, Tags={"sim2real": CHECK})["EgressDomain"]
    ctx.on_cleanup(_teardown(lambda: mp.delete_channel_group(ChannelGroupName=group),
                             "ResourceNotFoundException"))
    mp.create_channel(ChannelGroupName=group, ChannelName=channel, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: mp.delete_channel(ChannelGroupName=group, ChannelName=channel),
                             "ResourceNotFoundException"))
    made = mp.create_origin_endpoint(
        ChannelGroupName=group, ChannelName=channel, OriginEndpointName=endpoint,
        ContainerType="TS", HlsManifests=[{"ManifestName": "index"}], Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: mp.delete_origin_endpoint(
        ChannelGroupName=group, ChannelName=channel, OriginEndpointName=endpoint),
        "ResourceNotFoundException"))
    manifest = urllib.parse.urlsplit(made["HlsManifests"][0]["Url"])
    assert manifest.hostname == egress, (
        f"manifest host {manifest.hostname!r} is not the channel group's egress domain {egress!r}"
    )

    oac_id = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": ctx.unique_name("sim2real-xsvc-cfmp-oac-"),
        "Description": "sim2real signed packager origin",
        "OriginAccessControlOriginType": "mediapackagev2",
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _delete_oac(cf, oac_id), "NoSuchOriginAccessControl"))

    reference = ctx.unique_name("sim2real-xsvc-cfmp-d-")
    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": {
            "CallerReference": reference,
            "Comment": reference,
            "Enabled": True,
            "PriceClass": "PriceClass_100",
            "Origins": {"Quantity": 1, "Items": [{
                "Id": _ORIGIN_ID,
                "DomainName": egress,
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
                "MinTTL": 0, "DefaultTTL": 0, "MaxTTL": 0,
            },
            "CustomErrorResponses": {"Quantity": 2, "Items": [
                {"ErrorCode": 403, "ErrorCachingMinTTL": 0},
                {"ErrorCode": 404, "ErrorCachingMinTTL": 0},
            ]},
        },
        "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
    })["Distribution"]
    dist_id = dist["Id"]
    ctx.on_cleanup(_teardown(lambda: _retire_distribution(cf, dist_id), "NoSuchDistribution"))

    # Only CloudFront, acting for this one distribution, may read the endpoint.
    mp.put_origin_endpoint_policy(
        ChannelGroupName=group, ChannelName=channel, OriginEndpointName=endpoint,
        Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Sid": "OnlyThisDistribution",
            "Effect": "Allow",
            "Principal": {"Service": "cloudfront.amazonaws.com"},
            "Action": "mediapackagev2:GetObject",
            "Resource": made["Arn"],
            "Condition": {"StringEquals": {"AWS:SourceArn": dist["ARN"]}},
        }]}),
    )
    held = mp.get_origin_endpoint_policy(
        ChannelGroupName=group, ChannelName=channel, OriginEndpointName=endpoint)
    granted = json.loads(held["Policy"])["Statement"][0]["Condition"]["StringEquals"]["AWS:SourceArn"]
    assert granted == dist["ARN"], f"endpoint policy names {granted!r}, not the distribution"

    direct = ctx.endpoint_url(made["HlsManifests"][0]["Url"])
    unsigned = _poll_status(direct, ctx.http_verify, 403, 60)
    assert unsigned == 403, f"unsigned GET of the manifest answered {unsigned!r}, want 403"

    status = _wait_deployed(cf, dist_id, _cap(ctx, _DEPLOY_BUDGET_S))
    assert status == "Deployed", f"distribution still {status!r} at the deploy deadline"

    via_edge = ctx.endpoint_url(dist["DomainName"]) + manifest.path
    edge = _poll_status(via_edge, ctx.http_verify, 404, _cap(ctx, 300))
    assert edge == 404, (
        f"GET through the OAC distribution answered {edge!r}; want the origin's no-content 404, "
        f"which only a request the endpoint policy admits can reach"
    )

    again = _status_of(direct, ctx.http_verify)
    assert again == 403, f"unsigned GET answered {again!r} after the edge was admitted, want 403"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
