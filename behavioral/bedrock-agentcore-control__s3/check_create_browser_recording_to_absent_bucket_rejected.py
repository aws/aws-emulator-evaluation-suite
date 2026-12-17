"""create-browser-recording-to-absent-bucket-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-browser-recording-to-absent-bucket-rejected"
GROUP = "error-semantics"
SERVICES = ["bedrock-agentcore-control", "s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBrowser with session recording into a bucket that does not exist is refused and
    creates nothing; once the bucket exists the identical request yields a READY browser.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-session-recording.html
    """
    control = ctx.client("bedrock-agentcore-control")
    s3 = ctx.client("s3")
    bucket = _bucket_name(ctx, "sim2real-xsvc-brrec-")
    role_arn = _recording_role(ctx, bucket)

    missing = _refusal(lambda: s3.head_bucket(Bucket=bucket), f"HeadBucket({bucket})")
    assert missing[0] == "404", f"the recording bucket must not exist yet; got {missing!r}"

    name = _browser_name(ctx, "sim2realbrrec")
    request = {
        "name": name,
        "executionRoleArn": role_arn,
        "networkConfiguration": {"networkMode": "PUBLIC"},
        "recording": {"enabled": True,
                      "s3Location": {"bucket": bucket, "prefix": "sessions"}},
        "tags": {"sim2real": CHECK},
    }
    try:
        made = _until_role_accepted(lambda: control.create_browser(**request))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        bid = made["browserId"]
        ctx.on_cleanup(lambda: _delete_browser(control, bid))
        raise AssertionError(f"CreateBrowser accepted recording into absent bucket {bucket!r}")
    # The message names the request's bucket; it is compared with that name as a placeholder.
    got = (got[0], got[1].replace(bucket, "<bucket>"))
    want = ("ValidationException",
            "S3 location 's3://<bucket>/sessions/' does not exist or is in a different region")
    assert got == want, f"expected {want!r} for the absent bucket, got {got!r}"
    assert name not in _browser_names(control), (
        f"browser {name!r} is listed although its create was refused"
    )

    _create_bucket(ctx, s3, bucket)
    bid = _until_role_accepted(lambda: control.create_browser(**request))["browserId"]
    ctx.on_cleanup(lambda: _delete_browser(control, bid))
    browser = _settle(control, bid)
    assert browser["status"] == "READY", (
        f"the identical browser settled at {browser['status']!r}: {browser.get('failureReason')!r}"
    )
    recording = browser["recording"]
    assert (recording["enabled"], recording["s3Location"]["bucket"],
            recording["s3Location"]["prefix"]) == (True, bucket, "sessions"), (
        f"GetBrowser reports recording {recording!r}, expected the bucket just created"
    )
    assert name in _browser_names(control), f"READY browser {name!r} is missing from the list"


def _until_role_accepted(call):
    """Retry only while the new execution role is not yet assumable by the service."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role validation failed" not in err.get(
                "Message", ""
            ) or attempt == 9:
                raise
        time.sleep(min(2 * 2 ** attempt, 20))
    raise AssertionError("role never became assumable")


def _recording_role(ctx, bucket):
    """An execution role that may write recordings into the bucket."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-brrec-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket",
                   "s3:ListMultipartUploadParts", "s3:AbortMultipartUpload"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
    }]}
    iam.put_role_policy(RoleName=name, PolicyName="recording-write",
                        PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="recording-write"),
        "NoSuchEntity"))
    return role["Arn"]


def _gone_ok(undo, code):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return run_undo


def _refusal(call, what):
    """The (code, message) of a refused call; raises when the call succeeds."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"{what} succeeded; expected a refusal")


def _settle(control, bid):
    deadline = time.monotonic() + 240
    while True:
        browser = control.get_browser(browserId=bid)
        if browser["status"] not in ("CREATING", "UPDATING"):
            return browser
        if time.monotonic() > deadline:
            raise AssertionError(f"browser still {browser['status']!r} after 240s")
        time.sleep(2)


def _browser_names(control):
    names, token = set(), None
    while True:
        kwargs = {"type": "CUSTOM"}
        if token:
            kwargs["nextToken"] = token
        page = control.list_browsers(**kwargs)
        names.update(b["name"] for b in page["browserSummaries"])
        token = page.get("nextToken")
        if not token:
            return names


def _delete_browser(control, bid):
    """Delete the browser and read until the service reports it gone."""
    try:
        control.delete_browser(browserId=bid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 180
    while True:
        try:
            control.get_browser(browserId=bid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("browser still readable 180s after its delete")
        time.sleep(2)


def _browser_name(ctx, prefix):
    return "".join(c for c in ctx.unique_name(prefix) if c.isalnum())[:48]


def _bucket_name(ctx, prefix):
    raw = ctx.unique_name(prefix).lower()
    return "".join(c if c.isalnum() or c == "-" else "-" for c in raw)[:63].strip("-")


def _create_bucket(ctx, s3, bucket):
    # us-east-1 takes no LocationConstraint; every other Region needs one.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _drop_bucket(s3, bucket):
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
