"""bucket-policy-auth-type-condition-presigned-get-rejected."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-policy-auth-type-condition-presigned-get-rejected"
GROUP = "bucket-policy-conditions"
SERVICES = ["s3"]

#: Upper bound on how long a new or removed bucket policy may take to be enforced, in seconds.
_ENFORCE_S = 90.0
#: At most this many calls per wait; a policy is enforced within a few of them.
_MAX_PROBES = 25

_BODY = b"query-string-signed-read"


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _fetch(ctx, url: str) -> tuple:
    """(status, body bytes) of one GET of url; a 4xx or 5xx answer is returned, not raised."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _xml_error(body: bytes) -> tuple:
    """(Code, Message) of an S3 XML error document."""
    root = ET.fromstring(body)
    return root.findtext("Code"), root.findtext("Message")


def _until(ctx, probe, done, what: str, *, streak: int = 1):
    """Call probe() every 2 s until done(result) holds ``streak`` times in a row, within
    _ENFORCE_S, _MAX_PROBES calls and the check's time left.
    """
    left = ctx.time_left()
    cap = _ENFORCE_S if left is None else max(5.0, min(_ENFORCE_S, left - 60.0))
    deadline = time.monotonic() + cap
    held = 0
    for _ in range(_MAX_PROBES):
        result = probe()
        held = held + 1 if done(result) else 0
        if held >= streak:
            return result
        if time.monotonic() > deadline:
            break
        time.sleep(2.0)
    raise AssertionError(f"{what}: not reached within {cap:.0f}s or {_MAX_PROBES} calls, "
                         f"last result {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Remove the policy and every object, then the bucket; only NoSuchBucket counts as gone."""
    try:
        s3.delete_bucket_policy(Bucket=bucket)
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents") or []]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A Deny on s3:GetObject keyed on s3:authType REST-QUERY-STRING refuses a presigned GET with a
    403 AccessDenied document, while the same object read with a header-signed request is served.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sig-v4-authenticating-requests.html
    https://docs.aws.amazon.com/service-authorization/latest/reference/list_s3.html
    """
    s3 = ctx.client("s3")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    bucket = ctx.unique_name("sim2real-authtype-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(ctx.client("s3"), bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="report.txt", Body=_BODY)

    def presigned_get() -> tuple:
        url = s3.generate_presigned_url("get_object", Params={"Bucket": bucket, "Key": "report.txt"},
                                        ExpiresIn=300)
        return _fetch(ctx, url)

    before = presigned_get()
    assert before == (200, _BODY), f"with no policy a presigned GET must serve the object, got {before!r}"

    policy = {"Version": "2012-10-17", "Statement": [{
        "Sid": "NoQueryStringSignedReads", "Effect": "Deny",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "s3:GetObject", "Resource": f"arn:{partition}:s3:::{bucket}/*",
        "Condition": {"StringEquals": {"s3:authType": "REST-QUERY-STRING"}}}]}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    ctx.on_cleanup(lambda: ctx.client("s3").delete_bucket_policy(Bucket=bucket))

    status, body = _until(ctx, presigned_get, lambda r: r[0] != 200, "the auth-type Deny takes effect", streak=3)
    assert status == 403, f"a presigned GET under the Deny answered HTTP {status}, expected 403"
    want = ("AccessDenied",
            f"User: {caller} is not authorized to perform: s3:GetObject on resource: "
            f'"arn:{partition}:s3:::{bucket}/report.txt" with an explicit deny in a '
            "resource-based policy")
    got = _xml_error(body)
    assert got == want, f"the presigned GET's error document: expected {want!r}, got {got!r}"

    signed = s3.get_object(Bucket=bucket, Key="report.txt")["Body"].read()
    assert signed == _BODY, (
        f"a header-signed GetObject is REST-HEADER, outside the condition, and must be served; "
        f"read {signed!r}"
    )

    s3.delete_bucket_policy(Bucket=bucket)
    after = _until(ctx, presigned_get, lambda r: r[0] == 200,
                   "the presigned GET after the policy is removed")
    assert after == (200, _BODY), f"with the policy removed a presigned GET must serve the object, got {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
