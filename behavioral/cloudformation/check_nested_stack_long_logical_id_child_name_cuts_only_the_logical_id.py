"""nested-stack-long-logical-id-child-name-cuts-only-the-logical-id."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nested-stack-long-logical-id-child-name-cuts-only-the-logical-id"
GROUP = "nested_stacks"
SERVICES = ["cloudformation"]

_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED",
})
# 110 alphanumerics from fixed literals: a stable, readable logical id of exact length.
_LOGICAL_ID = ("LongChild" + "Abcdefghij0123456789" * 6)[:110]
_PARENT_PREFIX = "sim2real-nstname-"  # unique_name adds 12 hex characters
_STACK_ID = re.compile(
    r"^arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{12}:stack/(?P<name>[A-Za-z][A-Za-z0-9-]*)/"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)


def _status_of(cf, stack_id, settled, budget_s):
    """Read DescribeStacks every 2 s until the status is in ``settled``; return it."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in settled:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cf, stack_id, budget_s):
    """Delete by StackId and raise unless it reaches DELETE_COMPLETE."""
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        _status_of(cf, stack_id, _SETTLED, budget_s)
    cf.delete_stack(StackName=stack_id)
    status = _status_of(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, budget_s)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} delete ended {status!r}")


def _drop(fn, *gone_codes):
    def run_it():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return run_it


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A nested stack under a 110-character logical id gets a generated name under 128 characters.

    The name keeps the parent name and a random suffix and cuts the logical id segment to 56
    characters; the child completes, carries its parent's id, and is deleted with the parent.
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    budget = max(120.0, (ctx.time_left() or 900.0) / 3)

    bucket = ctx.unique_name("sim2real-nstname-tpl-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_drop(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    key = "child.json"
    child_body = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Queue": {"Type": "AWS::SQS::Queue",
                                "Properties": {"MessageRetentionPeriod": 600}}},
    })
    s3.put_object(Bucket=bucket, Key=key, Body=child_body.encode())
    ctx.on_cleanup(_drop(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))
    url = ctx.s3_object_url(f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{key}", bucket, key)

    parent = ctx.unique_name(_PARENT_PREFIX)
    assert len(parent) == 29 and len(_LOGICAL_ID) == 110, (parent, len(_LOGICAL_ID))
    parent_body = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {_LOGICAL_ID: {"Type": "AWS::CloudFormation::Stack",
                                    "Properties": {"TemplateURL": url}}},
    })
    made = {}
    ctx.on_cleanup(lambda: made.get("id") and _remove_stack(cf, made["id"], budget))
    made["id"] = parent_id = cf.create_stack(
        StackName=parent, TemplateBody=parent_body,
        Tags=[{"Key": "sim2real", "Value": parent}],
    )["StackId"]
    m = _STACK_ID.match(parent_id)
    assert m and m["name"] == parent, f"parent StackId {parent_id!r} is not a stack ARN of {parent}"

    status = _status_of(cf, parent_id, _SETTLED, budget)
    assert status == "CREATE_COMPLETE", f"parent stack ended {status!r}"

    resources = cf.describe_stack_resources(StackName=parent_id)["StackResources"]
    rows = [(r["LogicalResourceId"], r["ResourceType"], r["ResourceStatus"]) for r in resources]
    assert rows == [(_LOGICAL_ID, "AWS::CloudFormation::Stack", "CREATE_COMPLETE")], rows
    child_id = resources[0]["PhysicalResourceId"]
    m = _STACK_ID.match(child_id)
    assert m, f"child PhysicalResourceId {child_id!r} is not a stack ARN"
    child = m["name"]

    # The parent name survives whole and the logical id segment is cut to its first 56 characters,
    # so the name is 29 + 1 + 56 + 1 characters before a random suffix of 12 or 13 characters.
    shape = rf"{re.escape(parent)}-(?P<seg>[A-Za-z0-9]+)-(?P<sfx>[A-Z0-9]{{12,13}})"
    pieces = re.fullmatch(shape, child)
    assert pieces, f"child name {child!r} is not <parent>-<logical id segment>-<random suffix>"
    assert pieces["seg"] == _LOGICAL_ID[:56], (
        f"logical id segment {pieces['seg']!r} ({len(pieces['seg'])} chars), "
        f"expected the first 56 characters of the logical id"
    )
    assert len(child) == 87 + len(pieces["sfx"]) <= 128, f"child name length {len(child)}"

    described = cf.describe_stacks(StackName=child_id)["Stacks"][0]
    got = (described["StackName"], described["StackStatus"], described.get("ParentId"),
           described.get("RootId"))
    assert got == (child, "CREATE_COMPLETE", parent_id, parent_id), f"child stack reads {got!r}"
    by_name = cf.describe_stacks(StackName=child)["Stacks"][0]["StackId"]
    assert by_name == child_id, f"child stack by name resolves to {by_name!r}"

    _remove_stack(cf, parent_id, budget)
    after = cf.describe_stacks(StackName=child_id)["Stacks"][0]["StackStatus"]
    assert after == "DELETE_COMPLETE", f"child stack after the parent's delete reads {after!r}"
    try:
        cf.describe_stacks(StackName=child)
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        assert err == ("ValidationError", f"Stack with id {child} does not exist"), err
    else:
        raise AssertionError(f"deleted child stack {child} still resolves by name")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
