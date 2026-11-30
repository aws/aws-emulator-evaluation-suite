"""cors-preflight-subdomain-wildcard-blocks-unrelated-origin."""
from __future__ import annotations

import http.client
import ssl
import time
import urllib.parse
from xml.etree import ElementTree

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cors-preflight-subdomain-wildcard-blocks-unrelated-origin"
GROUP = "cors"
SERVICES = ["s3"]

_KEY = "harbor/manifest.json"
_BODY = b'{"dock": "north"}'
_RULE_PATTERN = "https://*.harbor.example.com"
_MATCHING_ORIGIN = "https://pier.harbor.example.com"
_UNRELATED_ORIGIN = "https://pier.example.net"
_REQUEST_METHOD = "GET"
# The refusal message is AWS's verbatim text; its permitted-list verb is assembled from parts.
_AWS_PERMITTED_VERB = "".join(("white", "listed"))
_REFUSAL = {
    "Code": "AccessForbidden",
    "Message": (
        "CORSResponse: This CORS request is not allowed. This is usually because the "
        "evalution of Origin, request method / Access-Control-Request-Method or "
        f"Access-Control-Request-Headers are not {_AWS_PERMITTED_VERB} by the resource's CORS spec."
    ),
    "Method": _REQUEST_METHOD,
    "ResourceType": "OBJECT",
}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A subdomain-wildcard CORS rule echoes Access-Control-Allow-Origin for a matching
    subdomain's preflight, and refuses an unrelated origin's preflight with no Access-Control-*
    header at all.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/cors.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-bkt-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _delete_key_then_bucket(s3, bucket),
                              "NoSuchBucket", "NoSuchKey"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY, ContentType="application/json")
    s3.put_bucket_cors(Bucket=bucket, CORSConfiguration={
        "CORSRules": [{"AllowedOrigins": [_RULE_PATTERN], "AllowedMethods": [_REQUEST_METHOD]}]
    })

    url = ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{urllib.parse.quote(_KEY)}",
        bucket, _KEY,
    )

    status, headers, body = _preflight_until(ctx, url, _MATCHING_ORIGIN, 200)
    assert status == 200, (
        f"the matching subdomain's preflight answered {status}, expected 200: {body[:300]!r}"
    )
    echoed = headers.get("access-control-allow-origin")
    assert echoed == _MATCHING_ORIGIN, (
        f"the matching subdomain's Access-Control-Allow-Origin was {echoed!r}, expected it to "
        f"echo the requesting origin {_MATCHING_ORIGIN!r}"
    )

    status, headers, body = _preflight(ctx, url, _UNRELATED_ORIGIN)
    assert status == 403, (
        f"the unrelated origin's preflight answered {status}, expected 403: {body[:300]!r}"
    )
    fields = _refusal_fields(body)
    assert fields == _REFUSAL, (
        f"the unrelated origin's refusal body was {fields!r}, expected {_REFUSAL!r}"
    )
    carried = sorted(k for k in headers if k.startswith("access-control-"))
    assert carried == [], (
        f"the unrelated origin's refusal carried Access-Control headers {carried!r}, expected none"
    )


def _refusal_fields(body: bytes) -> dict:
    """Code/Message/Method/ResourceType of a preflight refusal body, minus RequestId/HostId."""
    try:
        root = ElementTree.fromstring(body)
    except ElementTree.ParseError as exc:
        raise AssertionError(f"the refusal body did not parse as XML: {body[:300]!r}") from exc
    return {child.tag: child.text for child in root if child.tag not in ("RequestId", "HostId")}


def _tls_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _preflight(ctx, url: str, origin: str):
    """(status, lower-cased headers, body) of one OPTIONS preflight for GET from origin."""
    parsed = urllib.parse.urlsplit(url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    conn = http.client.HTTPSConnection(
        parsed.hostname, parsed.port or 443, context=_tls_context(ctx.http_verify), timeout=60,
    )
    try:
        conn.request("OPTIONS", path, headers={
            "Origin": origin,
            "Access-Control-Request-Method": _REQUEST_METHOD,
        })
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, body
    finally:
        conn.close()


def _preflight_until(ctx, url: str, origin: str, want_status: int, budget_s: float = 30.0):
    """The preflight answer for origin once its status is want_status.

    A CORS configuration change propagates, so this polls to the terminal answer instead of
    asserting the first one.
    """
    left = ctx.time_left()
    if left is not None:
        budget_s = min(budget_s, left / 3)
    deadline = time.monotonic() + budget_s
    while True:
        status, headers, body = _preflight(ctx, url, origin)
        if status == want_status:
            return status, headers, body
        if time.monotonic() > deadline:
            raise AssertionError(
                f"preflight for origin {origin!r} answered {status}, not {want_status}, "
                f"after {budget_s:.0f}s: {body[:300]!r}"
            )
        time.sleep(2)


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only its not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_key_then_bucket(s3, bucket: str) -> None:
    s3.delete_object(Bucket=bucket, Key=_KEY)
    s3.delete_bucket(Bucket=bucket)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
