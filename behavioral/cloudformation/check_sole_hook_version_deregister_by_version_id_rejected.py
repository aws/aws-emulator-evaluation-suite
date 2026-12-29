"""sole-hook-version-deregister-by-version-id-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sole-hook-version-deregister-by-version-id-rejected"
GROUP = "registry"
SERVICES = ["cloudformation"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _refused(call) -> tuple:
    """``(code, message)`` of the ClientError ``call()`` raises; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, answering {reply!r}")


def _hook_zip(type_name: str, revision: str) -> bytes:
    """A hook submission: schema, project settings and an inner handler bundle never invoked."""
    handler = io.BytesIO()
    with zipfile.ZipFile(handler, "w") as inner:
        inner.writestr("gate.py", "def handle(event, context):\n"
                                  "    return {'hookStatus': 'SUCCESS', 'message': 'pass'}\n")
    schema = {
        "typeName": type_name,
        "description": f"Pre-create gate on log groups, revision {revision}.",
        "documentationUrl": "https://example.com/gate",
        "typeConfiguration": {
            "properties": {"Level": {"description": "Ignored.", "type": "string"}},
            "additionalProperties": False,
        },
        "handlers": {"preCreate": {"targetNames": ["AWS::Logs::LogGroup"], "permissions": []}},
        "additionalProperties": False,
    }
    project = {"artifact_type": "HOOK", "typeName": type_name, "language": "python311",
               "runtime": "python3.11", "entrypoint": "gate.handle", "testEntrypoint": "gate.handle",
               "settings": {"protocolVersion": "2.0.0"}}
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as zf:
        zf.writestr("schema.json", json.dumps(schema))
        zf.writestr(".rpdk-config", json.dumps(project))
        zf.writestr("ResourceProvider.zip", handler.getvalue())
    return outer.getvalue()


def _empty_and_drop(s3, bucket: str) -> None:
    try:
        listing = s3.list_objects_v2(Bucket=bucket)
        while True:
            for item in listing.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
            if not listing.get("IsTruncated"):
                break
            listing = s3.list_objects_v2(Bucket=bucket,
                                         ContinuationToken=listing["NextContinuationToken"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _source_bucket(ctx, s3) -> str:
    """A private bucket of the check's own that the registry may fetch hook packages from."""
    bucket = ctx.unique_name("sim2real-hooksole-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    part = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    fetcher = {"Service": "resources.cloudformation.amazonaws.com"}
    own = {"StringEquals": {"aws:SourceAccount": ctx.account}}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": fetcher, "Action": "s3:GetObject",
         "Resource": f"arn:{part}:s3:::{bucket}/*", "Condition": own},
        {"Effect": "Allow", "Principal": fetcher, "Action": "s3:GetBucketLocation",
         "Resource": f"arn:{part}:s3:::{bucket}", "Condition": own},
    ]}))
    return bucket


def _register_version(ctx, cfn, s3, bucket: str, type_name: str, revision: str) -> str:
    """RegisterType one hook revision and wait for its registration to finish; its version ARN."""
    key = f"hook-{revision}.zip"
    s3.put_object(Bucket=bucket, Key=key, Body=_hook_zip(type_name, revision))
    token = cfn.register_type(Type="HOOK", TypeName=type_name,
                              SchemaHandlerPackage=f"s3://{bucket}/{key}")["RegistrationToken"]
    left = ctx.time_left()
    cap = 600.0 if left is None else max(5.0, min(600.0, left / 3))
    stop, nap = time.monotonic() + cap, 2.0
    while True:
        state = cfn.describe_type_registration(RegistrationToken=token)
        if state["ProgressStatus"] != "IN_PROGRESS":
            break
        if time.monotonic() > stop:
            raise AssertionError(f"hook revision {revision} still registering after {cap:.0f}s")
        # poll-interval: a hook registration provisions its handler for minutes; back off to 15 s.
        time.sleep(nap)
        nap = min(nap * 1.5, 15.0)
    assert state["ProgressStatus"] == "COMPLETE", (
        f"hook revision {revision} registration ended {state['ProgressStatus']!r}: "
        f"{state.get('Description')!r}")
    return state["TypeVersionArn"]


def _live_versions(cfn, type_name: str) -> list[str]:
    """Version ids of the hook that ListTypeVersions reports LIVE, every page read."""
    found, token = [], None
    while True:
        extra = {"NextToken": token} if token else {}
        page = cfn.list_type_versions(Type="HOOK", TypeName=type_name, DeprecatedStatus="LIVE",
                                      **extra)
        found += [row["VersionId"] for row in page.get("TypeVersionSummaries", [])]
        token = page.get("NextToken")
        if not token:
            return sorted(found)


def _hook_state(cfn, type_name: str) -> tuple:
    """``(DeprecatedStatus, DefaultVersionId)`` while DescribeType answers, else the error pair."""
    try:
        got = cfn.describe_type(Type="HOOK", TypeName=type_name)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    return got["DeprecatedStatus"], got.get("DefaultVersionId")


def _steady(read, done, limit_s: float = 180.0, runs: int = 3):
    """``read()`` until ``done`` holds for ``runs`` reads in a row or the limit passes; the last value.

    Registry reads can still disagree for a while after a deregistration returns.
    """
    stop = time.monotonic() + limit_s
    value, streak = read(), 0
    while True:
        streak = streak + 1 if done(value) else 0
        if streak >= runs or time.monotonic() > stop:
            return value
        time.sleep(2)
        value = read()


def _retire(cfn, type_name: str) -> None:
    """Deregister the hook by name; a hook already gone is done."""
    try:
        cfn.deregister_type(Type="HOOK", TypeName=type_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TypeNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeregisterType naming the VersionId of a private hook's only version is refused as the default
    version and leaves the hook live; deregistering the hook by name then removes it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_DeregisterType.html
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    org = re.sub(r"[^A-Za-z0-9]", "", ctx.unique_name("Hsv"))
    type_name = f"Sim2real::{org}::Gate"
    bucket = _source_bucket(ctx, s3)

    ctx.on_cleanup(lambda t=type_name: _retire(cfn, t))
    only_arn = _register_version(ctx, cfn, s3, bucket, type_name, "a")
    only = only_arn.rsplit("/", 1)[1]
    assert re.fullmatch(r"[A-Za-z0-9-]+", only), f"the version ARN ends in {only!r}"
    before = _hook_state(cfn, type_name)
    assert before == ("LIVE", only), f"the hook after one registration reads {before!r}"
    assert _live_versions(cfn, type_name) == [only], (
        f"live versions after one registration: {_live_versions(cfn, type_name)!r}")

    got = _refused(lambda: cfn.deregister_type(Type="HOOK", TypeName=type_name, VersionId=only))
    assert got == ("CFNRegistryException", f"Version '{only}' is the default version and cannot be "
                   f"deregistered. Deregister the resource type '{type_name}' instead."), (
        f"deregistering the sole hook version by id answered {got!r}")
    after = _hook_state(cfn, type_name)
    assert after == ("LIVE", only), f"the refused deregister changed the hook: {after!r}"
    version = cfn.describe_type(Type="HOOK", TypeName=type_name, VersionId=only)
    assert version["DeprecatedStatus"] == "LIVE", (
        f"the refused version reads {version['DeprecatedStatus']!r}")
    assert _live_versions(cfn, type_name) == [only], (
        f"live versions after the refusal: {_live_versions(cfn, type_name)!r}")

    cfn.deregister_type(Type="HOOK", TypeName=type_name)
    gone = _steady(lambda: _hook_state(cfn, type_name), lambda r: r[0] != "LIVE")
    assert gone == ("TypeNotFoundException", f"The type '{type_name}' cannot be found."), (
        f"describing the hook after it was deregistered by name answered {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
