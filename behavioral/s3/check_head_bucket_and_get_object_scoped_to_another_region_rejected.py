"""head-bucket-and-get-object-scoped-to-another-region-rejected."""
from __future__ import annotations

from xml.etree import ElementTree

import requests
from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "head-bucket-and-get-object-scoped-to-another-region-rejected"
GROUP = "auth"
SERVICES = ["s3"]


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket`` and then the bucket; a failure other than absence raises."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _send(ctx, creds, scope_region: str, method: str, url: str) -> requests.Response:
    """Send ``method url`` SigV4-signed with a credential scope naming ``scope_region``."""
    request = AWSRequest(method=method, url=url)
    S3SigV4Auth(creds, "s3", scope_region).add_auth(request)
    return requests.request(method, url, headers=dict(request.headers.items()),
                            verify=ctx.http_verify, timeout=60, allow_redirects=False)


def _error(body: bytes) -> dict:
    """The child elements of an S3 ``<Error>`` document, by tag."""
    root = ElementTree.fromstring(body)
    assert root.tag == "Error", f"expected an <Error> document, got <{root.tag}>: {body[:200]!r}"
    return {child.tag: child.text or "" for child in root}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A HeadBucket and a GetObject sent to the bucket's Regional endpoint but SigV4-scoped to
    another Region are refused 400 (HeadBucket bodiless, naming the bucket's Region in a header;
    GetObject AuthorizationHeaderMalformed), while the same requests scoped correctly answer 200.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadBucket.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-authenticating-requests.html
    """
    # The wrong scope is us-east-1, the Region a client signs for by default; us-west-2 when the
    # bucket itself lives in us-east-1.
    wrong = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN") or None)

    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-scope-")
    params = {"Bucket": bucket}
    # us-east-1 is CreateBucket's implicit Region and takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    body = b"scoped read payload"
    s3.put_object(Bucket=bucket, Key="scoped.txt", Body=body)

    base = ctx.service_url(f"https://s3.{ctx.region}.amazonaws.com")
    bucket_url = f"{base}/{bucket}"
    object_url = f"{bucket_url}/scoped.txt"

    head_ok = _send(ctx, creds, ctx.region, "HEAD", bucket_url)
    assert head_ok.status_code == 200, (
        f"HeadBucket scoped to the bucket's Region answered {head_ok.status_code}"
    )
    assert head_ok.headers.get("x-amz-bucket-region") == ctx.region, (
        f"HeadBucket 200 names Region {head_ok.headers.get('x-amz-bucket-region')!r}, "
        f"expected {ctx.region!r}"
    )

    head_bad = _send(ctx, creds, wrong, "HEAD", bucket_url)
    assert head_bad.status_code == 400, (
        f"HeadBucket scoped to {wrong!r} at the {ctx.region!r} endpoint answered "
        f"{head_bad.status_code}, expected 400"
    )
    assert head_bad.content == b"", f"the refused HeadBucket carried a body: {head_bad.content[:200]!r}"
    assert head_bad.headers.get("x-amz-bucket-region") == ctx.region, (
        f"the refused HeadBucket names Region {head_bad.headers.get('x-amz-bucket-region')!r}, "
        f"expected the bucket's {ctx.region!r}"
    )

    get_bad = _send(ctx, creds, wrong, "GET", object_url)
    assert get_bad.status_code == 400, (
        f"GetObject scoped to {wrong!r} answered {get_bad.status_code}: {get_bad.content[:300]!r}"
    )
    err = _error(get_bad.content)
    expected = (err.get("Code"), err.get("Region"), err.get("Message"))
    assert expected == (
        "AuthorizationHeaderMalformed",
        ctx.region,
        f"The authorization header is malformed; the region '{wrong}' is wrong; "
        f"expecting '{ctx.region}'",
    ), f"the refused GetObject answered (Code, Region, Message) {expected!r}"
    assert body not in get_bad.content, "the refused GetObject served the object's bytes"

    get_ok = _send(ctx, creds, ctx.region, "GET", object_url)
    assert get_ok.status_code == 200, (
        f"GetObject scoped to the bucket's Region answered {get_ok.status_code}: "
        f"{get_ok.content[:300]!r}"
    )
    assert get_ok.content == body, f"GetObject served {get_ok.content!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
