"""nested-stack-logical-id-over-255-characters-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nested-stack-logical-id-over-255-characters-rejected"
GROUP = "nested_stacks"
SERVICES = ["cloudformation"]

_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
_BASE = "Nest" + "Qrstuvwxyz9876543210" * 13  # 264 alphanumerics from fixed literals


def _final_status(cf, stack_id, settled, budget_s):
    """Poll DescribeStacks every 2 s until the status is in ``settled``; return it."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in settled:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _tear_down_stack(cf, stack_id, budget_s):
    """Delete by StackId; raise unless the stack reaches DELETE_COMPLETE."""
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        _final_status(cf, stack_id, _SETTLED, budget_s)
    cf.delete_stack(StackName=stack_id)
    status = _final_status(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, budget_s)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} delete ended {status!r}")


def _ignore_gone(fn, *codes):
    def call():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return call


def _parent_template(logical_id, url):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {logical_id: {"Type": "AWS::CloudFormation::Stack",
                                   "Properties": {"TemplateURL": url}}},
    })


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStack refuses a nested stack logical id of 256 characters and creates no stack.

    The same parent with a 255-character logical id deploys a child stack whose generated name stays
    within 128 characters, and deleting the parent deletes that child.
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    budget = max(120.0, (ctx.time_left() or 900.0) / 3)
    at_limit, past_limit = _BASE[:255], _BASE[:256]

    bucket = ctx.unique_name("sim2real-nstlid-tpl-")
    args = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_ignore_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    key = "child.json"
    s3.put_object(Bucket=bucket, Key=key, Body=json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Queue": {"Type": "AWS::SQS::Queue",
                                "Properties": {"MessageRetentionPeriod": 900}}},
    }).encode())
    ctx.on_cleanup(_ignore_gone(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))
    url = ctx.s3_object_url(f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{key}", bucket, key)

    # Past the limit: refused at CreateStack itself.
    bad = ctx.unique_name("sim2real-nstlid-bad-")
    try:
        resp = cf.create_stack(StackName=bad, TemplateBody=_parent_template(past_limit, url),
                               Tags=[{"Key": "sim2real", "Value": bad}])
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda sid=resp["StackId"]: _tear_down_stack(cf, sid, budget))
        raise AssertionError(f"a 256-character logical id was accepted: {resp['StackId']!r}")
    assert got[0] == "ValidationError", f"refusal code {got!r}"
    want = rf"Template format error: Resource name '{re.escape(past_limit)}' length is greater than 255\."
    assert re.fullmatch(want, got[1]), f"refusal message {got[1]!r}"
    try:
        cf.describe_stacks(StackName=bad)
    except ClientError as exc:
        absent = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"the refused stack {bad} exists")
    assert absent == ("ValidationError", f"Stack with id {bad} does not exist"), absent

    # At the limit: the same parent deploys, and its child stack belongs to it.
    good = ctx.unique_name("sim2real-nstlid-good-")
    made = {}
    ctx.on_cleanup(lambda: made.get("id") and _tear_down_stack(cf, made["id"], budget))
    made["id"] = good_id = cf.create_stack(
        StackName=good, TemplateBody=_parent_template(at_limit, url),
        Tags=[{"Key": "sim2real", "Value": good}],
    )["StackId"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{{12}}:stack/{good}/[0-9a-f-]{{36}}",
                        good_id), f"StackId {good_id!r}"
    status = _final_status(cf, good_id, _SETTLED, budget)
    assert status == "CREATE_COMPLETE", f"the 255-character parent ended {status!r}"
    res = cf.describe_stack_resources(StackName=good_id)["StackResources"]
    rows = [(r["LogicalResourceId"], r["ResourceType"], r["ResourceStatus"]) for r in res]
    assert rows == [(at_limit, "AWS::CloudFormation::Stack", "CREATE_COMPLETE")], rows
    child_id = res[0]["PhysicalResourceId"]
    m = re.fullmatch(r"arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{12}:stack/(?P<name>[A-Za-z][-A-Za-z0-9]*)"
                     r"/[0-9a-f-]{36}", child_id)
    assert m, f"child PhysicalResourceId {child_id!r} is not a stack ARN"
    assert m["name"].startswith(f"{good}-") and len(m["name"]) <= 128, (
        f"child name {m['name']!r} ({len(m['name'])} chars) is not <parent>-... within 128"
    )
    child = cf.describe_stacks(StackName=child_id)["Stacks"][0]
    got = (child["StackStatus"], child.get("ParentId"))
    assert got == ("CREATE_COMPLETE", good_id), f"child stack reads {got!r}"

    # Deleting the at-limit parent deletes its child stack too.
    _tear_down_stack(cf, good_id, budget)
    after = (cf.describe_stacks(StackName=good_id)["Stacks"][0]["StackStatus"],
             cf.describe_stacks(StackName=child_id)["Stacks"][0]["StackStatus"])
    assert after == ("DELETE_COMPLETE", "DELETE_COMPLETE"), f"parent and child after delete {after!r}"
    try:
        cf.describe_stacks(StackName=m["name"])
    except ClientError as exc:
        gone = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"deleted child stack {m['name']} still resolves by name")
    assert gone == ("ValidationError", f"Stack with id {m['name']} does not exist"), gone


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
