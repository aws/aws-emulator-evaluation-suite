"""mediapackagev2-origin-without-oac-rejected-beside-signed-twin."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mediapackagev2-origin-without-oac-rejected-beside-signed-twin"
GROUP = "origin-access-control"
SERVICES = ["cloudfront", "mediapackagev2"]

_DEPLOY_BUDGET_S = 1200
_SIGNED = "signed-packager"
_PLAIN = "plain-packager"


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


def _fetch(url: str, verify) -> int | None:
    """The status a GET of ``url`` answers; None when the connection gave no answer."""
    try:
        with urllib.request.urlopen(url, timeout=15, context=_tls(verify)) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except (urllib.error.URLError, OSError):
        return None


def _until_status(url: str, verify, want: int, budget_s: float) -> int | None:
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        got = _fetch(url, verify)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _bounded(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 420))


def _deployed(cf, dist_id: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        status = cf.get_distribution(Id=dist_id)["Distribution"]["Status"]
        if status == "Deployed" or time.monotonic() > deadline:
            return status
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _disable_then_delete(cf, dist_id: str) -> None:
    got = cf.get_distribution_config(Id=dist_id)
    config, etag = got["DistributionConfig"], got["ETag"]
    if config["Enabled"]:
        config["Enabled"] = False
        etag = cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)["ETag"]
    status = _deployed(cf, dist_id, 1500)
    if status != "Deployed":
        raise AssertionError(f"disabled distribution still {status!r}; left undeleted")
    cf.delete_distribution(Id=dist_id, IfMatch=etag)


def _drop_oac(cf, oac_id: str) -> None:
    etag = cf.get_origin_access_control(Id=oac_id)["ETag"]
    cf.delete_origin_access_control(Id=oac_id, IfMatch=etag)


def _origin(origin_id: str, domain: str, oac_id: str) -> dict:
    return {
        "Id": origin_id,
        "DomainName": domain,
        "CustomOriginConfig": {
            "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
            "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]},
        },
        "OriginAccessControlId": oac_id,
    }


def _behavior(origin_id: str) -> dict:
    return {
        "TargetOriginId": origin_id,
        "ViewerProtocolPolicy": "https-only",
        "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
        "MinTTL": 0, "DefaultTTL": 0, "MaxTTL": 0,
    }


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A MediaPackage v2 origin reached without an OAC is refused 403 by an endpoint policy granting
    the distribution, while its twin origin on the same endpoint and distribution, signed through an
    OAC, is admitted and answers the no-content 404.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-restricting-access-to-mediapackage.html
    """
    mp = ctx.client("mediapackagev2")
    cf = ctx.client("cloudfront")
    group = ctx.unique_name("sim2real-xsvc-cfmpt-g-")
    channel = ctx.unique_name("sim2real-xsvc-cfmpt-c-")
    endpoint = ctx.unique_name("sim2real-xsvc-cfmpt-e-")

    egress = mp.create_channel_group(ChannelGroupName=group, Tags={"sim2real": CHECK})["EgressDomain"]
    ctx.on_cleanup(_teardown(lambda: mp.delete_channel_group(ChannelGroupName=group),
                             "ResourceNotFoundException"))
    mp.create_channel(ChannelGroupName=group, ChannelName=channel, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: mp.delete_channel(ChannelGroupName=group, ChannelName=channel),
                             "ResourceNotFoundException"))
    made = mp.create_origin_endpoint(
        ChannelGroupName=group, ChannelName=channel, OriginEndpointName=endpoint,
        ContainerType="TS", HlsManifests=[{"ManifestName": "signed"}, {"ManifestName": "plain"}],
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: mp.delete_origin_endpoint(
        ChannelGroupName=group, ChannelName=channel, OriginEndpointName=endpoint),
        "ResourceNotFoundException"))
    paths = {m["ManifestName"]: urllib.parse.urlsplit(m["Url"]).path for m in made["HlsManifests"]}
    assert set(paths) == {"signed", "plain"}, f"endpoint manifests were {sorted(paths)!r}"

    oac_id = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": ctx.unique_name("sim2real-xsvc-cfmpt-oac-"),
        "Description": "sim2real twin packager origin",
        "OriginAccessControlOriginType": "mediapackagev2",
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop_oac(cf, oac_id), "NoSuchOriginAccessControl"))

    plain_behavior = dict(_behavior(_PLAIN), PathPattern="*/plain.m3u8")
    reference = ctx.unique_name("sim2real-xsvc-cfmpt-d-")
    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": {
            "CallerReference": reference,
            "Comment": reference,
            "Enabled": True,
            "PriceClass": "PriceClass_100",
            "Origins": {"Quantity": 2, "Items": [
                _origin(_SIGNED, egress, oac_id),
                _origin(_PLAIN, egress, ""),
            ]},
            "DefaultCacheBehavior": _behavior(_SIGNED),
            "CacheBehaviors": {"Quantity": 1, "Items": [plain_behavior]},
            "CustomErrorResponses": {"Quantity": 2, "Items": [
                {"ErrorCode": 403, "ErrorCachingMinTTL": 0},
                {"ErrorCode": 404, "ErrorCachingMinTTL": 0},
            ]},
        },
        "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
    })["Distribution"]
    dist_id = dist["Id"]
    ctx.on_cleanup(_teardown(lambda: _disable_then_delete(cf, dist_id), "NoSuchDistribution"))

    # The grant covers every request this distribution sends; only the signature differs.
    mp.put_origin_endpoint_policy(
        ChannelGroupName=group, ChannelName=channel, OriginEndpointName=endpoint,
        Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Sid": "DistributionReads",
            "Effect": "Allow",
            "Principal": {"Service": "cloudfront.amazonaws.com"},
            "Action": "mediapackagev2:GetObject",
            "Resource": made["Arn"],
            "Condition": {"StringEquals": {"AWS:SourceArn": dist["ARN"]}},
        }]}),
    )

    routes = cf.get_distribution_config(Id=dist_id)["DistributionConfig"]
    unsigned_origins = [o["Id"] for o in routes["Origins"]["Items"] if not o["OriginAccessControlId"]]
    assert unsigned_origins == [_PLAIN], f"origins without an OAC: {unsigned_origins!r}"

    status = _deployed(cf, dist_id, _bounded(ctx, _DEPLOY_BUDGET_S))
    assert status == "Deployed", f"distribution still {status!r} at the deploy deadline"

    base = ctx.endpoint_url(dist["DomainName"])
    signed = _until_status(base + paths["signed"], ctx.http_verify, 404, _bounded(ctx, 300))
    assert signed == 404, f"the OAC-signed twin answered {signed!r}, want the origin's 404"

    plain = _fetch(base + paths["plain"], ctx.http_verify)
    assert plain == 403, (
        f"the same endpoint through the origin without an OAC answered {plain!r}; an unsigned "
        f"CloudFront request must be refused 403 by the endpoint policy"
    )

    signed_again = _fetch(base + paths["signed"], ctx.http_verify)
    assert signed_again == 404, f"the signed twin answered {signed_again!r} after the refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
