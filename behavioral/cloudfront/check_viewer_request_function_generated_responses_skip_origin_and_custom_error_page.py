"""viewer-request-function-generated-responses-skip-origin-and-custom-error-page."""
from __future__ import annotations

import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "viewer-request-function-generated-responses-skip-origin-and-custom-error-page"
GROUP = "edge-functions"
SERVICES = ["cloudfront"]

#: The managed CachingDisabled cache policy, by its documented public id.
_NO_CACHE_POLICY = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
_LABEL = [{"Key": "sim2real", "Value": "edge-generated-response"}]

# Answers every request itself: a 301 for /moved/..., a 403 with a text body for anything else.
_EDGE_CODE = """
function handler(event) {
    var req = event.request;
    if (req.uri.indexOf('/moved/') === 0) {
        var ref = req.querystring.ref;
        var target = 'https://example.com/landing/' + req.uri.substring(7);
        if (ref) { target += '?ref=' + ref.value; }
        return { statusCode: 301, statusDescription: 'Moved Permanently',
                 headers: { 'location': { value: target } } };
    }
    return { statusCode: 403, statusDescription: 'Forbidden',
             headers: { 'content-type': { value: 'text/plain' } },
             body: { encoding: 'text', data: 'refused at edge: ' + req.uri } };
}
"""


def _cap(ctx, want_s):
    """A wait's deadline: want_s, bounded by what the runner has left less a margin."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 10.0))


def _wait(ctx, read, ok, want_s, what):
    """read() until ok(value); first read at once, then back off from 2 s to 20 s; raises on timeout."""
    stop = time.monotonic() + _cap(ctx, want_s)
    pause, seen = 2.0, None
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: not reached in time, last saw {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _settled(ctx, cf, dist_id):
    _wait(ctx, lambda: cf.get_distribution(Id=dist_id)["Distribution"]["Status"],
          lambda status: status == "Deployed", 1500, f"distribution {dist_id} Deployed")


def _retire_distribution(ctx, cf, dist_id):
    """Disable the distribution, wait for that to deploy, then delete it; already gone is done."""
    try:
        current = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    body = current["DistributionConfig"]
    if body["Enabled"]:
        body["Enabled"] = False
        cf.update_distribution(Id=dist_id, IfMatch=current["ETag"], DistributionConfig=body)
    _settled(ctx, cf, dist_id)
    cf.delete_distribution(Id=dist_id, IfMatch=cf.get_distribution(Id=dist_id)["ETag"])


def _retire_function(cf, name):
    """DeleteFunction, retried with backoff (10 tries) while a deleted distribution still holds it."""
    pause = 2.0
    for attempt in range(10):
        try:
            cf.delete_function(Name=name, IfMatch=cf.describe_function(Name=name)["ETag"])
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchFunctionExists":
                return
            if code != "FunctionInUse" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _fetch(ctx, base, route, path):
    """One GET through the edge without following redirects; None when no answer came back."""
    try:
        return requests.get(f"{base}{path}", headers=route, verify=ctx.http_verify, timeout=20,
                            allow_redirects=False)
    except requests.RequestException:
        return None


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A viewer-request function's own responses reach the viewer as written: its 301 carries the
    Location it built from the query string, and its 403 keeps its body although the distribution
    maps 403 to a custom error page, which applies only to answers from the origin.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/functions-event-structure.html
    """
    cf = ctx.client("cloudfront")

    fn_name = ctx.unique_name("sim2real-edgegen-")[:64]
    made = cf.create_function(Name=fn_name, FunctionCode=_EDGE_CODE.encode(),
                              FunctionConfig={"Comment": "sim2real generated responses",
                                              "Runtime": "cloudfront-js-2.0"})
    ctx.on_cleanup(lambda n=fn_name: _retire_function(cf, n))
    live = cf.publish_function(Name=fn_name, IfMatch=made["ETag"])["FunctionSummary"]["FunctionMetadata"]
    assert live["Stage"] == "LIVE", f"PublishFunction left stage {live['Stage']!r}"
    want_arn = f"arn:aws:cloudfront::{ctx.account}:function/{fn_name}"
    assert live["FunctionARN"] == want_arn, f"PublishFunction named the function {live['FunctionARN']!r}"

    origin_host = f"{fn_name.lower()}.example.com"
    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": {
            "CallerReference": ctx.unique_name("sim2real-edgegen-ref-"),
            "Comment": "sim2real function generated responses",
            "Enabled": True,
            "Origins": {"Quantity": 1, "Items": [{
                "Id": "unused-origin", "DomainName": origin_host,
                "CustomOriginConfig": {"HTTPPort": 80, "HTTPSPort": 443,
                                       "OriginProtocolPolicy": "https-only"},
            }]},
            "DefaultCacheBehavior": {
                "TargetOriginId": "unused-origin", "ViewerProtocolPolicy": "https-only",
                "CachePolicyId": _NO_CACHE_POLICY,
                "FunctionAssociations": {"Quantity": 1, "Items": [
                    {"FunctionARN": live["FunctionARN"], "EventType": "viewer-request"}]},
            },
            "CustomErrorResponses": {"Quantity": 1, "Items": [{
                "ErrorCode": 403, "ResponsePagePath": "/custom-error.html", "ResponseCode": "200",
                "ErrorCachingMinTTL": 0,
            }]},
        },
        "Tags": {"Items": _LABEL},
    })["Distribution"]
    dist_id = dist["Id"]
    ctx.on_cleanup(lambda d=dist_id: _retire_distribution(ctx, cf, d))
    assert re.fullmatch(r"E[A-Z0-9]+", dist_id), f"CreateDistributionWithTags returned Id {dist_id!r}"
    _settled(ctx, cf, dist_id)

    stored = cf.get_distribution_config(Id=dist_id)["DistributionConfig"]["CustomErrorResponses"]
    mapped = [(e["ErrorCode"], e["ResponsePagePath"], e["ResponseCode"]) for e in stored.get("Items", [])]
    assert mapped == [(403, "/custom-error.html", "200")], f"the stored custom error responses are {mapped!r}"

    base, route = ctx.endpoint_route(dist["DomainName"])

    moved = _wait(ctx, lambda: _fetch(ctx, base, route, "/moved/shoes/red?ref=spring"),
                  lambda r: r is not None and r.status_code == 301, 600, "the generated 301")
    assert moved.headers.get("Location") == "https://example.com/landing/shoes/red?ref=spring", (
        f"the generated 301 carried Location {moved.headers.get('Location')!r}"
    )

    bare = _fetch(ctx, base, route, "/moved/shoes/red")
    assert bare is not None and bare.status_code == 301, (
        f"the redirect without a query string answered {getattr(bare, 'status_code', None)!r}"
    )
    assert bare.headers.get("Location") == "https://example.com/landing/shoes/red", (
        f"without ref the Location was {bare.headers.get('Location')!r}"
    )

    refused = _wait(ctx, lambda: _fetch(ctx, base, route, "/private/report.csv"),
                    lambda r: r is not None and r.status_code < 500, 300, "the generated 403")
    assert refused.status_code == 403, (
        f"the function's 403 reached the viewer as {refused.status_code!r}; body {refused.text[:200]!r}"
    )
    assert refused.text == "refused at edge: /private/report.csv", (
        f"the function's 403 body was replaced: {refused.text[:200]!r}"
    )
    assert refused.headers.get("Content-Type") == "text/plain", (
        f"the generated 403 carried Content-Type {refused.headers.get('Content-Type')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
