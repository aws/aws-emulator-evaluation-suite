"""cfn-topstacks-stack-name-with-an-underscore-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-topstacks-stack-name-with-an-underscore-rejected"
GROUP = "stack-status-filter"
SERVICES = ["cloudformation"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStack refuses a stack name with an underscore with the exact ValidationError; the name lists nowhere, and a hyphenated twin of the same template creates and lists.

    Stack names hold only letters, digits and hyphens, so a target admitting an underscore accepts names real AWS never can.
    """
    prefix = ctx.unique_name("sim2real-scn-topstk-")
    cfn = ctx.client("cloudformation")
    bad = prefix + "_under"
    # A net in case a lenient target creates it. Guarded on the listing because on real AWS the name
    # cannot even be described: DescribeStacks refuses it with the same pattern ValidationError.
    ctx.on_cleanup(lambda: bad in _listed(ctx, prefix + "_", ["CREATE_IN_PROGRESS"] + _ACTIVE)
                   and _delete_net(ctx, bad))
    got = _error(lambda: cfn.create_stack(StackName=bad, TemplateBody=_template(_handles(1))))
    expected_message = (
        f"1 validation error detected: Value '{bad}' at 'stackName' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [a-zA-Z][-a-zA-Z0-9]*"
    )
    assert got == ("ValidationError", expected_message), (
        f"an underscore in a stack name must raise ValidationError with the exact message; got {got!r}"
    )
    listed = sorted(_listed(ctx, prefix + "_", ["CREATE_IN_PROGRESS"] + _ACTIVE))
    assert listed == [], f"the refused name must not list; got {listed!r}"

    good = prefix + "-hyphen"
    _create(ctx, good, _template(_handles(1)))
    assert sorted(_listed(ctx, prefix, _ACTIVE)) == [good], "the hyphenated control must create and list"


# ===== helpers =====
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


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS (real AWS refuses it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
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
    """The on_cleanup slot: raises if the stack did not reach DELETE_COMPLETE."""
    rc = _delete_stack(ctx, name)
    if rc != 0:
        raise AssertionError(f"stack {name} did not reach DELETE_COMPLETE")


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
