"""cors-allowed-header-with-two-wildcards-rejected."""

from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cors-allowed-header-with-two-wildcards-rejected"
GROUP = "cors"
SERVICES = ["s3"]

_ORIGIN = "https://app.example.com"
_KEY = "shared/notes.txt"
_KEPT_PATTERN = "x-amz-meta-*"
_TWO_WILDCARDS = "x-*-meta-*"
_NEIGHBOUR = "x-*"
_META_HEADER = "x-amz-meta-colour"
_OTHER_HEADER = "x-shop-meta-size"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _rule(header_pattern: str) -> dict:
    return {
        "AllowedOrigins": [_ORIGIN],
        "AllowedMethods": ["GET", "PUT"],
        "AllowedHeaders": [header_pattern],
        "MaxAgeSeconds": 60,
    }


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove every object, then the bucket; only NoSuchBucket counts as already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(fn) -> tuple:
    """(Code, Message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the CORS configuration to be refused, it was stored: {result!r}")


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _preflight(ctx, url: str, header: str) -> tuple:
    """(status, lower-cased headers) of an OPTIONS preflight asking to PUT with ``header``."""
    req = urllib.request.Request(
        url,
        method="OPTIONS",
        headers={
            "Origin": _ORIGIN,
            "Access-Control-Request-Method": "PUT",
            "Access-Control-Request-Headers": header,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            resp.read()
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        exc.read()
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}


def _preflight_until(ctx, url: str, header: str, status: int) -> dict:
    """Poll the preflight until it answers ``status``: a CORS change takes a moment to apply."""
    deadline = time.monotonic() + max(20.0, min(90.0, _time_left(ctx) - 60.0))
    while True:
        got, headers = _preflight(ctx, url, header)
        if got == status:
            return headers
        if time.monotonic() > deadline:
            raise AssertionError(
                f"preflight for {header!r} answered {got}, expected {status}; headers {headers!r}"
            )
        time.sleep(1.0)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """An AllowedHeaders pattern with two wildcards is refused and the stored CORS rule keeps
    governing preflights; the one-wildcard neighbour is accepted and widens what preflights allow.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ManageCorsUsing.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cors-wild-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_object(Bucket=bucket, Key=_KEY, Body=b"cross-origin notes")
    url = ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{urllib.parse.quote(_KEY)}", bucket, _KEY
    )

    s3.put_bucket_cors(Bucket=bucket, CORSConfiguration={"CORSRules": [_rule(_KEPT_PATTERN)]})
    allowed = _preflight_until(ctx, url, _META_HEADER, 200)
    assert allowed.get("access-control-allow-origin") == _ORIGIN, (
        f"preflight Access-Control-Allow-Origin was {allowed.get('access-control-allow-origin')!r}"
    )
    assert allowed.get("access-control-allow-headers") == _META_HEADER, (
        f"preflight Access-Control-Allow-Headers was {allowed.get('access-control-allow-headers')!r}"
    )
    _preflight_until(ctx, url, _OTHER_HEADER, 403)

    refused = _refusal(
        lambda: s3.put_bucket_cors(
            Bucket=bucket, CORSConfiguration={"CORSRules": [_rule(_TWO_WILDCARDS)]}
        )
    )
    expected = (
        "InvalidRequest",
        f'AllowedHeader "{_TWO_WILDCARDS}" can not have more than one wildcard.',
    )
    assert refused == expected, f"two-wildcard AllowedHeader answered {refused!r}, expected {expected!r}"

    stored = s3.get_bucket_cors(Bucket=bucket)["CORSRules"]
    headers_stored = [r.get("AllowedHeaders") for r in stored]
    assert headers_stored == [[_KEPT_PATTERN]], (
        f"after the refusal GetBucketCors holds AllowedHeaders {headers_stored!r}, "
        f"expected only the earlier [{_KEPT_PATTERN!r}]"
    )
    still = _preflight_until(ctx, url, _META_HEADER, 200)
    assert still.get("access-control-allow-headers") == _META_HEADER, (
        f"the kept rule's preflight now allows {still.get('access-control-allow-headers')!r}"
    )
    blocked = _preflight_until(ctx, url, _OTHER_HEADER, 403)
    assert "access-control-allow-origin" not in blocked, (
        f"a header only the refused pattern matches got CORS headers: {blocked!r}"
    )

    s3.put_bucket_cors(Bucket=bucket, CORSConfiguration={"CORSRules": [_rule(_NEIGHBOUR)]})
    stored = s3.get_bucket_cors(Bucket=bucket)["CORSRules"]
    headers_stored = [r.get("AllowedHeaders") for r in stored]
    assert headers_stored == [[_NEIGHBOUR]], (
        f"the one-wildcard neighbour stored AllowedHeaders {headers_stored!r}, expected [[{_NEIGHBOUR!r}]]"
    )
    widened = _preflight_until(ctx, url, _OTHER_HEADER, 200)
    assert widened.get("access-control-allow-headers") == _OTHER_HEADER, (
        f"under {_NEIGHBOUR!r} the preflight allowed {widened.get('access-control-allow-headers')!r}, "
        f"expected {_OTHER_HEADER!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
