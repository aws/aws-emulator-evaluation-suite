"""cfn-s3-lifecycle-object-size-less-than-over-twenty-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-s3-lifecycle-object-size-less-than-over-twenty-characters-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_FINAL = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}
# 20 and 21 characters, both the decimal 4096 padded with leading zeros.
_AT_LIMIT = "4096".zfill(20)
_PAST_LIMIT = "4096".zfill(21)
_SIZE_PATH = "/Resources/Shelf/Properties/LifecycleConfiguration/Rules/0/ObjectSizeLessThan"
_SIZE_REASON = (
    "#/LifecycleConfiguration/Rules/0/ObjectSizeLessThan: expected maxLength: 20, actual: 21"
)


def _shelf(bucket: str, size: str) -> str:
    rule = {"Id": "small-objects", "Status": "Enabled", "ExpirationInDays": 3650,
            "ObjectSizeLessThan": size}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Shelf": {
                "Type": "AWS::S3::Bucket",
                "Properties": {"BucketName": bucket,
                               "LifecycleConfiguration": {"Rules": [rule]}},
            },
        },
    })


def _await_final(cfn, stack: str, ceiling_s: float = 240.0) -> str:
    end = time.monotonic() + ceiling_s
    while True:
        st = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if st in _FINAL:
            return st
        if time.monotonic() > end:
            raise AssertionError(f"stack never left {st!r} within {ceiling_s}s")
        time.sleep(3)


def _tear_down(cfn, stack: str) -> None:
    try:
        cfn.delete_stack(StackName=stack)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 180})


def _schema_errors(cfn, stack: str) -> list:
    """The stack's VALIDATION_ERROR events as (logical id, path, reason)."""
    out, kw = [], {"StackName": stack}
    while True:
        resp = cfn.describe_events(**kw)
        for e in resp["OperationEvents"]:
            if e.get("EventType") == "VALIDATION_ERROR":
                out.append((e.get("LogicalResourceId"), e.get("ValidationPath"),
                            e.get("ValidationStatusReason")))
        if "NextToken" not in resp:
            return out
        kw["NextToken"] = resp["NextToken"]


def _denied(fn) -> tuple:
    try:
        res = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call should have failed, it returned {res!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lifecycle rule's ObjectSizeLessThan string holds at most 20 characters: 20 deploys and S3
    applies the size it encodes, 21 stops the stack before the bucket exists.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    ok_bucket = ctx.unique_name("sim2real-xsvc-oslt-a-")
    ok_stack = ctx.unique_name("sim2real-xsvc-oslt-a-")
    cfn.create_stack(StackName=ok_stack, TemplateBody=_shelf(ok_bucket, _AT_LIMIT), Tags=labels)
    ctx.on_cleanup(lambda: _tear_down(cfn, ok_stack))
    st = _await_final(cfn, ok_stack)
    assert st == "CREATE_COMPLETE", f"20-character size stack settled as {st!r}"
    rules = s3.get_bucket_lifecycle_configuration(Bucket=ok_bucket)["Rules"]
    seen = [(r.get("ID"), r.get("Filter")) for r in rules]
    # S3 serves a size filter inside an And operator with an empty prefix.
    assert seen == [("small-objects", {"And": {"Prefix": "", "ObjectSizeLessThan": 4096}})], (
        f"S3 lifecycle rules read back as {seen!r}, expected one rule filtering below 4096 bytes"
    )

    long_bucket = ctx.unique_name("sim2real-xsvc-oslt-b-")
    long_stack = ctx.unique_name("sim2real-xsvc-oslt-b-")
    cfn.create_stack(StackName=long_stack, TemplateBody=_shelf(long_bucket, _PAST_LIMIT),
                     Tags=labels)
    ctx.on_cleanup(lambda: _tear_down(cfn, long_stack))
    st = _await_final(cfn, long_stack)
    assert st == "ROLLBACK_COMPLETE", f"21-character size stack settled as {st!r}"
    errs = _schema_errors(cfn, long_stack)
    assert errs == [("Shelf", _SIZE_PATH, _SIZE_REASON)], (
        f"expected one validation error ('Shelf', {_SIZE_PATH!r}, {_SIZE_REASON!r}), got {errs!r}"
    )
    rest = [r["LogicalResourceId"]
            for r in cfn.list_stack_resources(StackName=long_stack)["StackResourceSummaries"]]
    assert rest == [], f"the refused stack lists resources {rest!r}"
    got = _denied(lambda: s3.head_bucket(Bucket=long_bucket))
    assert got == ("404", "Not Found"), f"HeadBucket for the refused stack's bucket gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
