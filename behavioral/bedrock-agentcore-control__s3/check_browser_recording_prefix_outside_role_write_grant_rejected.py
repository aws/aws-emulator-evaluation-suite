"""browser-recording-prefix-outside-role-write-grant-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-recording-prefix-outside-role-write-grant-rejected"
GROUP = "recording"
SERVICES = ["bedrock-agentcore-control", "s3"]

_GRANTED = "granted/"
_WITHHELD = "withheld/"


def _sandbox_name(ctx, stem: str) -> str:
    raw = ctx.unique_name(f"sim2real_{stem}_")
    return "".join(ch for ch in raw if ch.isalnum() or ch == "_")[:44]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _swallow(codes, fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": item["Key"]} for item in page.get("Contents", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch})
    s3.delete_bucket(Bucket=bucket)


def _grant(bucket: str, prefixes) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:ListMultipartUploadParts", "s3:AbortMultipartUpload"],
         "Resource": [f"arn:aws:s3:::{bucket}/{p}*" for p in prefixes]},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"}]})


def _until_accepted(call):
    """Repeat ``call`` while the role's newest policy is still propagating; bounded, backing off."""
    pause = 2.0
    for attempt in range(9):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 8:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    raise AssertionError("unreachable")


def _ready(control, browser_id: str) -> dict:
    limit = time.monotonic() + 180
    while True:
        got = control.get_browser(browserId=browser_id)
        if got["status"] != "CREATING":
            return got
        if time.monotonic() > limit:
            raise AssertionError(f"browser {browser_id!r} never left CREATING")
        time.sleep(2)


def _retire(control, browser_id: str) -> None:
    _swallow({"ResourceNotFoundException"}, lambda: control.delete_browser(browserId=browser_id))
    limit = time.monotonic() + 150
    while time.monotonic() < limit:
        try:
            if control.get_browser(browserId=browser_id)["status"] == "DELETED":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"browser {browser_id!r} survived DeleteBrowser for 150s")


def _browser_names(control) -> set:
    names, token = set(), None
    while True:
        page = control.list_browsers(type="CUSTOM", **({"nextToken": token} if token else {}))
        names.update(b["name"] for b in page.get("browserSummaries", []))
        token = page.get("nextToken")
        if not token:
            return names


def _keys(s3, bucket: str, prefix: str) -> list:
    return [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
            for o in page.get("Contents", [])]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBrowser refuses a recording prefix its execution role cannot write, creating nothing,
    and accepts the identical request once the role's policy grants that prefix.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-session-recording.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")

    bucket = ctx.unique_name("sim2real-xsvc-rgr-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    region_arg = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **region_arg)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))

    role = ctx.unique_name("sim2real-xsvc-rgr-role-")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]})
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _swallow({"NoSuchEntity"}, lambda: iam.delete_role(RoleName=role)))
    iam.put_role_policy(RoleName=role, PolicyName="recording-write", PolicyDocument=_grant(bucket, [_GRANTED]))
    ctx.on_cleanup(lambda: _swallow({"NoSuchEntity"}, lambda: iam.delete_role_policy(
        RoleName=role, PolicyName="recording-write")))
    # fixed-wait: IAM propagation of the new role; the first CreateBrowser also retries.
    time.sleep(8)

    def create(name, prefix):
        return control.create_browser(
            name=name, networkConfiguration={"networkMode": "PUBLIC"}, executionRoleArn=role_arn,
            recording={"enabled": True, "s3Location": {"bucket": bucket, "prefix": prefix}},
            tags={"sim2real": CHECK})

    control_name = _sandbox_name(ctx, "rgrok")
    control_id = _until_accepted(lambda: create(control_name, _GRANTED))["browserId"]
    ctx.on_cleanup(lambda: _retire(control, control_id))
    assert _ready(control, control_id)["status"] == "READY", "the granted-prefix browser did not reach READY"
    assert _keys(s3, bucket, _GRANTED), f"nothing was written under the granted prefix {_GRANTED!r}"
    assert control_name in _browser_names(control), "ListBrowsers omits the READY granted-prefix browser"

    refused_name = _sandbox_name(ctx, "rgrno")
    def create_tracked():
        made = create(refused_name, _WITHHELD)
        ctx.on_cleanup(lambda: _retire(control, made["browserId"]))
        return made

    code, message = _refusal(create_tracked)
    assert code == "ValidationException", f"the withheld prefix was refused with {code!r}, expected ValidationException"
    # The role ARN and the bucket name sit between the fixed head and tail of the message.
    assert message.startswith("The execution role '") and message.endswith(f"/{_WITHHELD}'"), (
        f"the withheld-prefix refusal does not read \"The execution role '<role>' ... /{_WITHHELD}'\""
    )
    assert "' does not have permission to write to S3 location 's3://" in message and bucket in message, (
        "the withheld-prefix refusal does not say the role cannot write to the bucket's location"
    )
    assert refused_name not in _browser_names(control), "the refused CreateBrowser left a browser behind"
    assert _keys(s3, bucket, _WITHHELD) == [], "the refused CreateBrowser still wrote under the withheld prefix"

    iam.put_role_policy(RoleName=role, PolicyName="recording-write",
                        PolicyDocument=_grant(bucket, [_GRANTED, _WITHHELD]))
    restored_id = _until_accepted(lambda: create(refused_name, _WITHHELD))["browserId"]
    ctx.on_cleanup(lambda: _retire(control, restored_id))
    restored = _ready(control, restored_id)
    assert restored["status"] == "READY", f"the restored request settled at {restored['status']!r}"
    assert restored["name"] == refused_name, f"restored browser is named {restored['name']!r}"
    assert _keys(s3, bucket, _WITHHELD), "the accepted request wrote nothing under the newly granted prefix"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
