"""cfn-s3-duplicate-stack-name-rejected-and-bucket-untouched."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-s3-duplicate-stack-name-rejected-and-bucket-untouched"
GROUP = "negative-classes"
SERVICES = ["cloudformation", "s3"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStack with the name of an existing bucket stack is refused with the exact
    AlreadyExistsException message; the original stack, the real S3 bucket it declares and the
    active-stack count it contributes to all stay exactly as they were.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    tok = ctx.unique_name("sim2real-cfns3-dup-")
    stack = f"{tok}-s"
    stack_id = _launch(ctx, stack, _template({"Data": {"Type": "AWS::S3::Bucket"}}))
    assert _settle(cfn, stack) == "CREATE_COMPLETE", "the stack did not create"
    before = [(r["LogicalResourceId"], r["PhysicalResourceId"], r["LastUpdatedTimestamp"])
              for r in _resources(cfn, stack)]
    assert len(before) == 1, f"the stack should hold one bucket row, lists {before!r}"
    bucket = before[0][1]
    s3.head_bucket(Bucket=bucket)
    created_before = _bucket_created(s3, bucket)

    code, message = _error(lambda: cfn.create_stack(StackName=stack, TemplateBody=_template(
        {"Other": {"Type": "AWS::S3::Bucket"}, "More": {"Type": "AWS::S3::Bucket"}})))
    assert (code, message) == ("AlreadyExistsException", f"Stack [{stack}] already exists"), (
        f"creating a second stack named {stack!r} raised {(code, message)!r}, expected "
        f"('AlreadyExistsException', 'Stack [{stack}] already exists')"
    )

    stacks = cfn.describe_stacks(StackName=stack)["Stacks"]
    assert [s["StackId"] for s in stacks] == [stack_id], (
        f"the name resolves to {[s['StackId'] for s in stacks]!r}, expected only {stack_id!r}"
    )
    assert stacks[0]["StackStatus"] == "CREATE_COMPLETE", (
        f"the original stack moved to {stacks[0]['StackStatus']!r}"
    )
    after = [(r["LogicalResourceId"], r["PhysicalResourceId"], r["LastUpdatedTimestamp"])
             for r in _resources(cfn, stack)]
    assert after == before, f"the refused create changed the stack's resources: {before!r} -> {after!r}"
    s3.head_bucket(Bucket=bucket)
    assert _bucket_created(s3, bucket) == created_before, (
        f"the real bucket {bucket!r}'s creation time moved from {created_before!r}, it was deleted "
        f"and recreated rather than left untouched"
    )
    assert _active_stacks(cfn, tok) == [stack], (
        f"the active listing under {tok!r} is {_active_stacks(cfn, tok)!r}; the name must appear once"
    )


#: The stack statuses the task counts as ACTIVE — exactly the two its derivation filters on.
_ACTIVE = ("CREATE_COMPLETE", "UPDATE_COMPLETE")

#: The stack create/delete poll. Over 300, so the suite's re-validation ceiling is lifted to fit a
#: stack round trip that rolls back or tears down a bucket.
_STACK_DEADLINE_S = 600

def _template(resources: dict, outputs: dict | None = None) -> str:
    body: dict = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}
    if outputs:
        body["Outputs"] = outputs
    return json.dumps(body)

def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")

def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS, because real AWS
    rejects it and an emulator accepting it is the finding."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")

def _bucket_created(s3, bucket: str):
    """The bucket's CreationDate from ListBuckets — unchanged only if the same physical bucket
    survived, since a delete-then-recreate under the same name would get a fresh one."""
    return next(b["CreationDate"] for b in s3.list_buckets()["Buckets"] if b["Name"] == bucket)

def _stack_status(cfn, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = cfn.describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]

def _settle(cfn, stack: str) -> str:
    """Poll until the stack leaves every *_IN_PROGRESS state and return where it landed."""
    return _poll(lambda: _stack_status(cfn, stack), lambda s: not s.endswith("_IN_PROGRESS"),
                 timeout_s=float(_STACK_DEADLINE_S), interval_s=4.0,
                 description=f"stack {stack} settled")

def _launch(ctx, stack: str, body: str, *, cfn=None, params: dict | None = None) -> str:
    """create_stack asynchronously with its delete registered on the very next statement; returns
    the StackId. The teardown raises if the delete does not reach GONE."""
    cfn = cfn or ctx.client("cloudformation")

    def _delete_net() -> None:
        cfn.delete_stack(StackName=stack)
        status = _poll(lambda: _stack_status(cfn, stack),
                       lambda s: s in ("GONE", "DELETE_FAILED"),
                       timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                       description=f"stack {stack} deleted")
        assert status == "GONE", f"stack {stack} failed to delete, reached {status!r}"

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=body,
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in (params or {}).items()],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(_delete_net)
    return stack_id

def _resources(cfn, stack: str) -> list[dict]:
    """Every StackResourceSummary, PAGINATED (a page holds at most 100)."""
    rows: list[dict] = []
    for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack):
        rows.extend(page["StackResourceSummaries"])
    return rows

def _active_stacks(cfn, prefix: str) -> list[str]:
    """The task's first step, scoped to this check's own stacks: the account is shared, so every
    other stack in it is someone else's estate and not part of the answer."""
    names: list[str] = []
    for page in cfn.get_paginator("list_stacks").paginate(StackStatusFilter=list(_ACTIVE)):
        names.extend(s["StackName"] for s in page["StackSummaries"]
                     if s["StackName"].startswith(prefix))
    return sorted(names)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
