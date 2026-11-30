"""cors-preflight-under-a-star-allowed-header-grants-every-requested-header."""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cors-preflight-under-a-star-allowed-header-grants-every-requested-header"
GROUP = "cors"
SERVICES = ["s3"]

_SITE = "https://shop.example.org"
_PATH = "inbox/report.txt"
_ASKED = ["content-type", "x-amz-meta-reviewer", "x-request-trace"]


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A rule whose AllowedHeaders is "*" grants a preflight for any request headers, naming each
    requested header back; the cross-origin PUT that follows is answered with the allowed origin
    and stores its metadata.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ManageCorsUsing.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    s3.put_bucket_cors(Bucket=bucket, CORSConfiguration={"CORSRules": [{
        "AllowedOrigins": [_SITE], "AllowedMethods": ["PUT"], "AllowedHeaders": ["*"],
    }]})
    url = ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{urllib.parse.quote(_PATH)}", bucket, _PATH
    )

    asked = {"Origin": _SITE, "Access-Control-Request-Method": "PUT",
             "Access-Control-Request-Headers": ",".join(_ASKED)}
    headers = _preflight_until_granted(ctx, url, asked)
    granted = _names(headers.get("access-control-allow-headers"))
    assert granted == set(_ASKED), (
        f"Access-Control-Allow-Headers named {granted!r}, expected exactly {sorted(_ASKED)!r}"
    )
    assert headers.get("access-control-allow-origin") == _SITE, (
        f"Access-Control-Allow-Origin was {headers.get('access-control-allow-origin')!r}"
    )
    assert _names(headers.get("access-control-allow-methods")) == {"put"}, (
        f"Access-Control-Allow-Methods was {headers.get('access-control-allow-methods')!r}"
    )

    # A different header set on the same rule is granted the same way: nothing is pre-listed.
    other = {"Origin": _SITE, "Access-Control-Request-Method": "PUT",
             "Access-Control-Request-Headers": "x-amz-meta-shelf"}
    status, headers, body = _send(ctx, "OPTIONS", url, other)
    assert status == 200, f"a preflight asking only x-amz-meta-shelf answered {status}: {body[:300]!r}"
    granted = _names(headers.get("access-control-allow-headers"))
    assert granted == {"x-amz-meta-shelf"}, f"the second preflight granted {granted!r}"

    presigner = ctx.client("s3", config=Config(signature_version="s3v4",
                                               s3={"addressing_style": "path"}))
    put_url = presigner.generate_presigned_url("put_object", ExpiresIn=300, Params={
        "Bucket": bucket, "Key": _PATH, "ContentType": "text/plain",
        "Metadata": {"reviewer": "kim"},
    })
    status, headers, body = _send(ctx, "PUT", put_url, {
        "Origin": _SITE, "Content-Type": "text/plain", "x-amz-meta-reviewer": "kim",
    }, b"quarterly")
    assert status == 200, f"the cross-origin presigned PUT answered {status}: {body[:300]!r}"
    assert headers.get("access-control-allow-origin") == _SITE, (
        f"the cross-origin PUT's Access-Control-Allow-Origin was "
        f"{headers.get('access-control-allow-origin')!r}"
    )
    head = s3.head_object(Bucket=bucket, Key=_PATH)
    assert head["Metadata"] == {"reviewer": "kim"}, f"the stored metadata is {head['Metadata']!r}"
    assert head["ContentType"] == "text/plain", f"the stored type is {head['ContentType']!r}"


def _names(value):
    """The set of lower-cased names in a comma-separated header value."""
    return {part.strip().lower() for part in (value or "").split(",") if part.strip()}


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _send(ctx, method, url, headers, data=None):
    """(status, lower-cased headers, body) of one raw HTTP request; error statuses are returned."""
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=60, context=_tls(ctx.http_verify)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def _preflight_until_granted(ctx, url, headers):
    """The headers of the first 200 preflight; a new CORS configuration may take a moment to apply."""
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left / 3))
    deadline = time.monotonic() + budget
    while True:
        status, got, body = _send(ctx, "OPTIONS", url, headers)
        if status == 200:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"the preflight still answered {status} after {budget:.0f}s: "
                                 f"{body[:300]!r}")
        time.sleep(2)


def _drop_bucket(s3, bucket):
    """Delete every object version in the bucket, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as err:
        if err.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_bucket(ctx, s3):
    """A new tagged bucket in the check's Region, deleted at cleanup."""
    bucket = ctx.unique_name("sim2real-corsstar-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
