"""cfn-topstacks-list-stack-resources-forged-next-token-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-topstacks-list-stack-resources-forged-next-token-rejected"
GROUP = "stack-resource-inventory"
SERVICES = ["cloudformation"]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A NextToken CloudFormation never issued is a ValidationError naming the bad token; one it
    issued for a different stack fails the token's embedded checksum instead. Only the matching
    stack's own token resumes its listing."""
    name = ctx.unique_name("sim2real-scn-topstk-")
    _create(ctx, name, _template(_handles(101)))
    cfn = ctx.client("cloudformation")

    bogus = "bm90LWEtdG9rZW4="
    err = _error(lambda: cfn.list_stack_resources(StackName=name, NextToken=bogus))
    assert err.get("Code") == "ValidationError", f"a forged NextToken must raise ValidationError; got {err!r}"
    assert err.get("Message") == f"{bogus} is not a valid NextToken", (
        f"expected the forged token echoed back in the message; got {err!r}"
    )

    first = cfn.list_stack_resources(StackName=name)
    token = first.get("NextToken")
    assert token, "page one of a 101-resource stack must carry a NextToken"
    rest = cfn.list_stack_resources(StackName=name, NextToken=token)
    assert len(rest["StackResourceSummaries"]) == 1, (
        f"the issued token must resume at the last resource; page two holds "
        f"{len(rest['StackResourceSummaries'])}"
    )

    other = ctx.unique_name("sim2real-scn-topstk-other-")
    _create(ctx, other, _template(_handles(1)))
    cross = _error(lambda: cfn.list_stack_resources(StackName=other, NextToken=token))
    assert cross.get("Code") == "ValidationError", (
        f"a token issued for a different stack must raise ValidationError; got {cross!r}"
    )
    assert cross.get("Message") == "Hash mismatch.", (
        f"a genuine token carries a stack-scoped checksum, so a foreign stack must fail that "
        f"check distinctly from an unparsable token; got {cross!r}"
    )

    retry = cfn.list_stack_resources(StackName=name, NextToken=token)
    assert [r["LogicalResourceId"] for r in retry["StackResourceSummaries"]] == [
        r["LogicalResourceId"] for r in rest["StackResourceSummaries"]
    ], (
        f"the token's own stack must still resume the identical page after a rejected foreign use; "
        f"got {retry['StackResourceSummaries']!r}, expected {rest['StackResourceSummaries']!r}"
    )


# ===== self-contained plumbing =====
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


def _error(fn) -> dict:
    """The AWS error dict fn() raises; raises itself when the call SUCCEEDS (real AWS refuses it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError("the call succeeded; real AWS refuses it, so there is no error")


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
    """The on_cleanup slot: raises when the stack does not reach DELETE_COMPLETE."""
    try:
        rc = _delete_stack(ctx, name)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"stack {name} delete raised {type(exc).__name__}: {exc}") from exc
    if rc != 0:
        raise RuntimeError(f"stack {name} did not reach DELETE_COMPLETE")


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
