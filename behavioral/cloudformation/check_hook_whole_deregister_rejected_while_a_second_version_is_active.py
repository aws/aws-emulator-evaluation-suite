"""hook-whole-deregister-rejected-while-a-second-version-is-active."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hook-whole-deregister-rejected-while-a-second-version-is-active"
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
    bucket = ctx.unique_name("sim2real-hookdr-").lower()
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


def _settled(read, done, limit_s: float = 180.0, runs: int = 3):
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
    """Deregister each non-default live version, then the hook itself; a hook already gone is done."""
    try:
        described = cfn.describe_type(Type="HOOK", TypeName=type_name)
        for version in _live_versions(cfn, type_name):
            if version != described.get("DefaultVersionId"):
                cfn.deregister_type(Type="HOOK", TypeName=type_name, VersionId=version)
        cfn.deregister_type(Type="HOOK", TypeName=type_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TypeNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deregistering a private hook by its type ARN is refused while a second version is still active;
    once that version is deregistered on its own, the same request deregisters the hook.

    Reference: https://docs.aws.amazon.com/cloudformation-cli/latest/hooks-userguide/deregistering-hooks.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_DeregisterType.html
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    org = re.sub(r"[^A-Za-z0-9]", "", ctx.unique_name("Hdr"))
    type_name = f"Sim2real::{org}::Gate"
    bucket = _source_bucket(ctx, s3)

    ctx.on_cleanup(lambda t=type_name: _retire(cfn, t))
    first_arn = _register_version(ctx, cfn, s3, bucket, type_name, "a")
    second_arn = _register_version(ctx, cfn, s3, bucket, type_name, "b")
    type_shape = (rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
                  rf"type/hook/{re.escape(type_name.replace('::', '-'))}")
    for version_arn in (first_arn, second_arn):
        assert re.fullmatch(type_shape + r"/[A-Za-z0-9-]+", version_arn), (
            f"a registration answered a version ARN off the hook type-ARN shape: {version_arn!r}")
    first, second = first_arn.rsplit("/", 1)[1], second_arn.rsplit("/", 1)[1]
    hook_arn = first_arn.rsplit("/", 1)[0]
    assert re.fullmatch(type_shape, hook_arn), f"the hook type ARN reads {hook_arn!r}"
    assert second_arn.rsplit("/", 1)[0] == hook_arn and first != second, (
        f"two registrations of one hook gave versions {first!r} and {second!r} under different types")
    before = _hook_state(cfn, type_name)
    assert before[0] == "LIVE" and before[1] in (first, second), (
        f"the hook after two registrations reads {before!r}")
    default = before[1]
    assert _live_versions(cfn, type_name) == sorted([first, second]), (
        f"live versions after two registrations: {_live_versions(cfn, type_name)!r}")

    got = _refused(lambda: cfn.deregister_type(Arn=hook_arn))
    assert got == ("CFNRegistryException", "This type has more than one active version. Please "
                   "deregister non-default active versions before attempting to deregister the type."), (
        f"deregistering the hook with two active versions answered {got!r}")
    after = _hook_state(cfn, type_name)
    assert after == ("LIVE", default), f"the refused deregister changed the hook: {after!r}"
    still = _live_versions(cfn, type_name)
    assert still == sorted([first, second]), f"live versions after the refusal: {still!r}"

    other = second if default == first else first
    cfn.deregister_type(Type="HOOK", TypeName=type_name, VersionId=other)
    remaining = _settled(lambda: _live_versions(cfn, type_name), lambda v: v == [default])
    assert remaining == [default], f"live versions after the other one was retired: {remaining!r}"
    old = _settled(lambda: cfn.describe_type(Type="HOOK", TypeName=type_name,
                                             VersionId=other)["DeprecatedStatus"],
                   lambda v: v == "DEPRECATED")
    assert old == "DEPRECATED", f"the separately deregistered version reads {old!r}"

    cfn.deregister_type(Arn=hook_arn)
    gone = _settled(lambda: _hook_state(cfn, type_name), lambda r: r[0] != "LIVE")
    assert gone == ("TypeNotFoundException", f"The type '{type_name}' cannot be found."), (
        f"describing the hook after it was deregistered answered {gone!r}")
    left = _settled(lambda: _live_versions(cfn, type_name), lambda v: v == [])
    assert left == [], f"live versions after the hook was deregistered: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
