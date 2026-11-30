"""cfn-topstacks-update-removing-a-retained-resource-drops-it-from-the-tally-but-keeps-it."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-topstacks-update-removing-a-retained-resource-drops-it-from-the-tally-but-keeps-it"
GROUP = "stack-resource-inventory"
SERVICES = ["cloudformation", "ssm"]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An update that removes a DeletionPolicy Retain parameter and a plain one drops both from
    ListStackResources, records the retained one DELETE_SKIPPED, and leaves it alive at SSM while the
    plain one is deleted: the tally counts what the stack manages, not what still exists.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-attribute-deletionpolicy.html
    """
    from botocore.exceptions import ClientError

    name = ctx.unique_name("sim2real-scn-topstk-")
    kept = ctx.unique_name("sim2real-scn-topstk-keep-")
    dropped = ctx.unique_name("sim2real-scn-topstk-drop-")
    cfn = ctx.client("cloudformation")
    ssm = ctx.client("ssm")
    ctx.on_cleanup(lambda: _delete_parameter(ssm, kept))

    def param(pname: str) -> dict:
        return {"Type": "AWS::SSM::Parameter",
                "Properties": {"Name": pname, "Type": "String", "Value": "sim2real"}}

    handles = _handles(2)
    _create(ctx, name, _template({**handles, "Keep": {**param(kept), "DeletionPolicy": "Retain"},
                                  "Drop": param(dropped)}))
    before = sorted(r["LogicalResourceId"] for r in _summaries(ctx, name))
    assert before == sorted([*handles, "Keep", "Drop"]), f"the created stack lists {before!r}"

    cfn.update_stack(StackName=name, TemplateBody=_template(handles))
    status = _await(ctx, name, _UPDATE_TERMINAL)
    assert status == "UPDATE_COMPLETE", f"the update reached {status!r}, expected UPDATE_COMPLETE"

    after = sorted(r["LogicalResourceId"] for r in _summaries(ctx, name))
    assert after == sorted(handles), (
        f"after the update ListStackResources lists {after!r}; both removed resources must leave "
        f"the tally, retained or not"
    )
    final = {}
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=name):
        for e in page["StackEvents"]:
            # Events arrive newest first, so the first one seen per resource is its last transition.
            final.setdefault(e["LogicalResourceId"], e["ResourceStatus"])
    assert (final.get("Keep"), final.get("Drop")) == ("DELETE_SKIPPED", "DELETE_COMPLETE"), (
        f"the last events for Keep and Drop are {(final.get('Keep'), final.get('Drop'))!r}, expected "
        f"('DELETE_SKIPPED', 'DELETE_COMPLETE')"
    )

    value = ssm.get_parameter(Name=kept)["Parameter"]["Value"]
    assert value == "sim2real", f"the retained parameter holds {value!r}, expected sim2real"
    try:
        ssm.get_parameter(Name=dropped)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"parameter {dropped} still exists after its resource was removed")
    assert got == ("ParameterNotFound", ""), (
        f"GetParameter on the removed plain parameter returned {got!r}, expected "
        f"('ParameterNotFound', '')"
    )


def _delete_parameter(ssm, pname: str) -> None:
    """Delete the parameter the stack retained; only ParameterNotFound means it is already gone."""
    from botocore.exceptions import ClientError

    try:
        ssm.delete_parameter(Name=pname)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


# ===== helpers (self-contained) =====
#: Every stack poll is bounded by this many seconds; a stack of WaitConditionHandles settles in
#: seconds and a rolled-back or deleted one well inside it.
_STACK_DEADLINE_S = 300

_CREATE_TERMINAL = ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "GONE")
_UPDATE_TERMINAL = ("UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE",
                    "UPDATE_ROLLBACK_FAILED", "GONE")


def _template(resources: dict) -> str:
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources},
                      sort_keys=True)


def _handles(n: int, prefix: str = "Handle") -> dict:
    """n WaitConditionHandles: a resource CloudFormation creates by itself, in seconds, for free."""
    return {f"{prefix}{i:03d}": {"Type": "AWS::CloudFormation::WaitConditionHandle"} for i in range(n)}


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


def _stack_status(ctx, name: str) -> str:
    """The stack's status by NAME, or "GONE" once CloudFormation no longer resolves the name."""
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=name)["Stacks"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError" and "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _await(ctx, name: str, terminal) -> str:
    return _poll(lambda: _stack_status(ctx, name), lambda s: s in terminal,
                 description=f"stack {name} reached one of {tuple(terminal)!r}")


def _delete_stack(ctx, name: str) -> None:
    """Delete by name and wait for the name to stop resolving; raises when the stack survives."""
    cfn = ctx.client("cloudformation")
    if _stack_status(ctx, name) == "GONE":
        return
    cfn.delete_stack(StackName=name)
    status = _await(ctx, name, ("GONE", "DELETE_FAILED"))
    if status == "DELETE_FAILED":
        stuck = [r["LogicalResourceId"] for r in _summaries(ctx, name)
                 if r["ResourceStatus"] == "DELETE_FAILED"]
        cfn.delete_stack(StackName=name, RetainResources=stuck)
        status = _await(ctx, name, ("GONE", "DELETE_FAILED"))
    if status != "GONE":
        raise AssertionError(f"stack {name} ended {status!r}, not deleted")


def _create(ctx, name: str, body: str) -> str:
    """create_stack with the delete registered FIRST; waits for CREATE_COMPLETE, returns the StackId."""
    ctx.verify_account_safety()
    ctx.on_cleanup(lambda: _delete_stack(ctx, name))  # BEFORE the create: a kill mid-create strands nothing
    stack_id = ctx.client("cloudformation").create_stack(
        StackName=name, TemplateBody=body, Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    status = _await(ctx, name, _CREATE_TERMINAL)
    assert status == "CREATE_COMPLETE", (
        f"stack {name} reached {status!r}, expected CREATE_COMPLETE -- read its stack events"
    )
    return stack_id


def _summaries(ctx, stack: str) -> list:
    """Every ListStackResources summary, following NextToken."""
    out: list = []
    for page in ctx.client("cloudformation").get_paginator("list_stack_resources").paginate(
            StackName=stack):
        out.extend(page["StackResourceSummaries"])
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
