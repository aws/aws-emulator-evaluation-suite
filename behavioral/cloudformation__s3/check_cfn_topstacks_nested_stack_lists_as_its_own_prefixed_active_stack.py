"""cfn-topstacks-nested-stack-lists-as-its-own-prefixed-active-stack."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-topstacks-nested-stack-lists-as-its-own-prefixed-active-stack"
GROUP = "stack-resource-inventory"
SERVICES = ["cloudformation", "s3"]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A nested stack's auto-generated name starts with its parent's own name, so a status-filtered
    ListStacks scoped to the parent's name prefix also returns the nested stack as its own ACTIVE
    entry -- counted once by the parent, yet carrying ParentId/RootId back to the parent's StackId.
    """
    bucket = _nested_bucket(ctx)
    child = _template({**_handles(2), "Topic": _topic()})
    ctx.client("s3").put_object(Bucket=bucket, Key="child.json", Body=child.encode())
    parent = ctx.unique_name("sim2real-scn-topstk-")
    parent_id = _create(ctx, parent, _template({
        "Kid": {"Type": "AWS::CloudFormation::Stack", "Properties": {"TemplateURL": _object_url(ctx, bucket, "child.json")}},
        **_handles(1)}))

    assert _tally(_summaries(ctx, parent)) == {"AWS::CloudFormation::Stack": 1,
                                                "AWS::CloudFormation::WaitConditionHandle": 1}, (
        f"the parent must count the nested stack as one resource; got {_tally(_summaries(ctx, parent))!r}"
    )
    active = _listed(ctx, parent, _ACTIVE)
    kids = sorted(n for n in active if n != parent)
    assert len(kids) == 1 and kids[0].startswith(parent + "-Kid-"), (
        f"the nested stack must list as its own active stack named {parent + '-Kid-'!r}...; got {kids!r}"
    )
    summary = active[kids[0]]
    assert (summary.get("ParentId"), summary.get("RootId")) == (parent_id, parent_id), (
        f"the nested summary's ParentId/RootId must both be the parent's StackId; got "
        f"{(summary.get('ParentId'), summary.get('RootId'))!r}"
    )
    assert "ParentId" not in active[parent], f"the root stack must carry no ParentId; got {active[parent]!r}"
    assert _tally(_summaries(ctx, kids[0])) == _declared(child), (
        f"the nested stack tallies {_tally(_summaries(ctx, kids[0]))!r}, its template declares {_declared(child)!r}"
    )
    physical = [r["PhysicalResourceId"] for r in _summaries(ctx, parent) if r["LogicalResourceId"] == "Kid"]
    assert physical == [summary["StackId"]], (
        f"the parent's Kid resource must resolve to the nested StackId; got {physical!r}"
    )


def _nested_bucket(ctx) -> str:
    """A private bucket holding the child template."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-scn-topstk-tpl-")
    kwargs = {"Bucket": bucket}
    # us-east-1 is named because it is the one region where S3 refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _object_url(ctx, bucket: str, key: str) -> str:
    """The object's path-style S3 URL CloudFormation reads the template from."""
    return ctx.s3_object_url(f"https://s3.{ctx.region}.amazonaws.com/{bucket}/{key}", bucket, key)


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Empty then delete. NoSuchBucket is not a failure -- an earlier cleanup may have run first."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "404"):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


#: Every stack poll is bounded by this many seconds. A rolled-back create of the cheap resource
#: types used here was measured at 15 s and a WaitConditionHandle-only stack at 6 s.
_STACK_DEADLINE_S = 300

_CREATE_TERMINAL = ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "GONE")
_UPDATE_TERMINAL = ("UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE",
                    "UPDATE_ROLLBACK_FAILED", "GONE")
_ACTIVE = ["CREATE_COMPLETE", "UPDATE_COMPLETE"]


def _template(resources: dict, description: str | None = None) -> str:
    body = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}
    if description is not None:
        body["Description"] = description
    return json.dumps(body, sort_keys=True)


def _handles(n: int, prefix: str = "Handle") -> dict:
    """n WaitConditionHandles: a resource CloudFormation creates by itself, in seconds, for free."""
    return {f"{prefix}{i:03d}": {"Type": "AWS::CloudFormation::WaitConditionHandle"} for i in range(n)}


def _topic() -> dict:
    return {"Type": "AWS::SNS::Topic"}


def _parameter() -> dict:
    return {"Type": "AWS::SSM::Parameter", "Properties": {"Type": "String", "Value": "sim2real"}}


def _log_group(retention: int = 1) -> dict:
    return {"Type": "AWS::Logs::LogGroup", "Properties": {"RetentionInDays": retention}}


def _poll(probe, predicate, *, timeout_s=float(_STACK_DEADLINE_S), interval_s=3.0,
          description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS (real AWS refuses it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS refuses it, so there is no error code")


def _stack_status(ctx, name: str) -> str:
    """The stack's status by NAME, or "GONE" once CloudFormation no longer resolves the name."""
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=name)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _await(ctx, name: str, terminal) -> str:
    return _poll(lambda: _stack_status(ctx, name), lambda s: s in terminal,
                 description=f"stack {name} reached one of {tuple(terminal)!r}")


def _delete_stack(ctx, name: str) -> int:
    """Delete by name and wait; 0 when the name no longer resolves. Retains a DELETE_FAILED resource."""
    cfn = ctx.client("cloudformation")
    if _stack_status(ctx, name) == "GONE":
        return 0
    cfn.delete_stack(StackName=name)
    status = _await(ctx, name, ("GONE", "DELETE_FAILED"))
    if status == "DELETE_FAILED":
        stuck = [r["LogicalResourceId"] for r in _summaries(ctx, name)
                 if r["ResourceStatus"] == "DELETE_FAILED"]
        cfn.delete_stack(StackName=name, RetainResources=stuck)
        status = _await(ctx, name, ("GONE", "DELETE_FAILED"))
    return 0 if status == "GONE" else 1


def _delete_net(ctx, name: str) -> None:
    """The on_cleanup slot: a failed delete must raise, not get swallowed as a printed leak."""
    rc = _delete_stack(ctx, name)
    assert rc == 0, f"stack {name} did not reach DELETE_COMPLETE"


def _create(ctx, name: str, body: str, *, expect: str = "CREATE_COMPLETE", wait: bool = True) -> str:
    """create_stack with the delete registered FIRST; returns the StackId."""
    ctx.verify_account_safety()
    ctx.on_cleanup(lambda: _delete_net(ctx, name))  # BEFORE the create: a kill mid-create strands nothing
    stack_id = ctx.client("cloudformation").create_stack(
        StackName=name, TemplateBody=body, Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    if wait:
        status = _await(ctx, name, _CREATE_TERMINAL)
        assert status == expect, (
            f"stack {name} reached {status!r}, expected {expect!r} -- read its stack events"
        )
    return stack_id


def _summaries(ctx, stack: str) -> list:
    """Every ListStackResources summary, following NextToken. A stack's page holds at most 100."""
    out: list = []
    for page in ctx.client("cloudformation").get_paginator("list_stack_resources").paginate(
            StackName=stack):
        out.extend(page["StackResourceSummaries"])
    return out


def _listed(ctx, prefix: str, statuses) -> dict:
    """{StackName: summary} for every stack whose name starts with prefix, under a status filter."""
    out: dict = {}
    pages = ctx.client("cloudformation").get_paginator("list_stacks").paginate(
        StackStatusFilter=list(statuses))
    for page in pages:
        for s in page["StackSummaries"]:
            if s["StackName"].startswith(prefix):
                out[s["StackName"]] = s
    return out


def _tally(summaries) -> dict:
    """{ResourceType: count}, the per-type breakdown the task reports."""
    out: dict = {}
    for r in summaries:
        out[r["ResourceType"]] = out.get(r["ResourceType"], 0) + 1
    return out


def _declared(body: str) -> dict:
    """{ResourceType: count} straight from the template text, so the expectation is never frozen."""
    out: dict = {}
    for res in json.loads(body)["Resources"].values():
        out[res["Type"]] = out.get(res["Type"], 0) + 1
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
