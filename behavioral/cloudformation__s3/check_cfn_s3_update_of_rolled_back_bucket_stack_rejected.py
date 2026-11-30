"""cfn-s3-update-of-rolled-back-bucket-stack-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-s3-update-of-rolled-back-bucket-stack-rejected"
GROUP = "negative-classes"
SERVICES = ["cloudformation", "s3"]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ROLLBACK_COMPLETE stack accepts only Delete: UpdateStack is refused and the bucket count
    stays frozen until the stack is deleted, after which its name is reused by a healthy stack
    that joins the count in its place.
    """
    cfn = ctx.client("cloudformation")
    tok = ctx.unique_name("sim2real-cfns3-rbupd-")
    live, dead = f"{tok}-live", f"{tok}-dead"
    _launch(ctx, live, _template({"Handle": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}))
    dead_id = _launch(ctx, dead, _template({"Data": {"Type": "AWS::S3::Bucket",
                                           "Properties": {"BucketName": "Upper_Case_Name"}}}))
    assert _settle(cfn, live) == "CREATE_COMPLETE", "the control stack did not create"
    assert _settle(cfn, dead) == "ROLLBACK_COMPLETE", "the broken stack did not roll back"

    fixed = _template({"Data": {"Type": "AWS::S3::Bucket"}})

    # Positive control: the valid template updates the healthy stack and it starts to count.
    cfn.update_stack(StackName=live, TemplateBody=fixed)
    status = _settle(cfn, live)
    assert status == "UPDATE_COMPLETE", f"the control update reached {status!r}"

    # Break exactly one thing: the target is the rolled-back stack.
    code, message = _error(lambda: cfn.update_stack(StackName=dead, TemplateBody=fixed))
    assert code == "ValidationError", (
        f"updating a ROLLBACK_COMPLETE stack raised {code!r}, expected 'ValidationError'"
    )
    expected = f"Stack:{dead_id} is in ROLLBACK_COMPLETE state and can not be updated."
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    # The effect is absent: the refused stack did not move and gained no live bucket.
    assert _stack_status(cfn, dead) == "ROLLBACK_COMPLETE", (
        f"the refused stack moved to {_stack_status(cfn, dead)!r}"
    )
    rows = [(r["ResourceType"], r["ResourceStatus"]) for r in _resources(cfn, dead)]
    assert rows == [("AWS::S3::Bucket", "DELETE_COMPLETE")], (
        f"the refused stack now lists {rows!r}"
    )

    got = _breakdown(cfn, tok)
    assert got["total"] == [live], (
        f"after the refused update only {live!r} declares a live bucket in an active stack; got {got!r}"
    )

    # The one operation a ROLLBACK_COMPLETE stack DOES accept is Delete.
    cfn.delete_stack(StackName=dead)
    deleted_status = _poll(lambda: _stack_status(cfn, dead), lambda s: s == "GONE",
                            timeout_s=float(_STACK_DEADLINE_S), interval_s=4.0,
                            description=f"stack {dead} deleted")
    assert deleted_status == "GONE", f"the rolled-back stack delete reached {deleted_status!r}"

    # A mutation on the now-dead name fails for a different reason than ROLLBACK_COMPLETE did.
    code, message = _error(lambda: cfn.update_stack(StackName=dead, TemplateBody=fixed))
    assert code == "ValidationError", (
        f"updating a deleted stack raised {code!r}, expected 'ValidationError'"
    )
    assert message == f"Stack [{dead}] does not exist", (
        f"expected message {f'Stack [{dead}] does not exist'!r}, got {message!r}"
    )

    # The freed name is reusable: a healthy stack takes it over and joins the count.
    reused_id = _launch(ctx, dead, fixed)
    assert reused_id != dead_id, "the reused name must get a fresh StackId"
    assert _settle(cfn, dead) == "CREATE_COMPLETE", "the reused name did not create cleanly"
    got = _breakdown(cfn, tok)
    assert sorted(got["total"]) == sorted([live, dead]), (
        f"once the rolled-back stack's name is reused by a healthy one, both must count; got {got!r}"
    )


#: The stack statuses the task counts as ACTIVE — exactly the two its derivation filters on.
_ACTIVE = ("CREATE_COMPLETE", "UPDATE_COMPLETE")

#: The S3 bucket variants the task breaks the answer down by, keyed on CloudFormation resource type.
_VARIANTS = {
    "AWS::S3::Bucket": "regular",
    "AWS::S3Vectors::VectorBucket": "vector",
    "AWS::S3Tables::TableBucket": "table",
}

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
    """The (code, message) fn() raises; raises itself when the call SUCCEEDS, because real AWS
    rejects it and an emulator accepting it is the finding."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")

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
    the StackId. The net raises when the delete does not reach GONE."""
    cfn = cfn or ctx.client("cloudformation")

    def _delete_net() -> None:
        cfn.delete_stack(StackName=stack)
        status = _poll(lambda: _stack_status(cfn, stack),
                       lambda s: s in ("GONE", "DELETE_FAILED"),
                       timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                       description=f"stack {stack} deleted")
        if status != "GONE":
            raise AssertionError(f"stack {stack} delete reached {status!r}, expected GONE")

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

def _breakdown(cfn, prefix: str) -> dict:
    """The task's derivation: active stacks -> their resource types -> which bucket variants each
    declares. A stack counts ONCE in `total` however many buckets it declares."""
    out: dict = {"total": [], "regular": [], "vector": [], "table": []}
    for name in _active_stacks(cfn, prefix):
        kinds = {_VARIANTS[r["ResourceType"]] for r in _resources(cfn, name)
                 if r["ResourceType"] in _VARIANTS}
        if kinds:
            out["total"].append(name)
            for kind in sorted(kinds):
                out[kind].append(name)
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
