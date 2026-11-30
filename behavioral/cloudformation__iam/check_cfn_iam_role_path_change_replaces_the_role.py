"""cfn-iam-role-path-change-replaces-the-role."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-iam-role-path-change-replaces-the-role"
GROUP = "deploy"
SERVICES = ["cloudformation", "iam"]

#: A create, update or delete on a stack can run for minutes; this only caps a hung wait.
_STACK_S = 600.0
_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_NAMED_IAM = ["CAPABILITY_NAMED_IAM"]
_REPLACING = (
    "Requested update requires the creation of a new physical resource; hence creating one."
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing an AWS::IAM::Role's Path replaces the role: the update completes on a new role whose
    GetAtt Arn and RoleId carry the new path, and the old role is deleted.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-iam-role.html
    """
    cfn = ctx.client("cloudformation")
    iam = ctx.client("iam")
    stack_name = ctx.unique_name("sim2real-cfnreal-rolepath-")
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack_name))

    stack_id = cfn.create_stack(
        StackName=stack_name, Capabilities=_NAMED_IAM, Tags=_TAGS, TemplateBody=_template("/sim2real/a/")
    )["StackId"]
    created = _settle(ctx, cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"create ended {created['StackStatus']!r}: {created.get('StackStatusReason')!r}"
    )
    old_name = _physical(cfn, stack_id, "Role")
    old = iam.get_role(RoleName=old_name)["Role"]
    assert old["Path"] == "/sim2real/a/", f"GetRole.Path was {old['Path']!r}"

    rows = _update(ctx, cfn, stack_id, "Role", _template("/sim2real/b/"), Capabilities=_NAMED_IAM)
    new_name = _assert_replaced(rows, old_name)
    new = iam.get_role(RoleName=new_name)["Role"]
    assert new["Path"] == "/sim2real/b/", f"the replacement's Path was {new['Path']!r}"
    assert new["RoleId"] != old["RoleId"], f"a replacement mints a new RoleId, got {new['RoleId']!r}"
    outputs = {o["OutputKey"]: o["OutputValue"] for o in _stack(cfn, stack_id)["Outputs"]}
    assert outputs["RoleArn"] == new["Arn"], (
        f"GetAtt Role.Arn was {outputs['RoleArn']!r}, IAM's Arn is {new['Arn']!r}"
    )
    got = _error(lambda: iam.get_role(RoleName=old_name))
    assert got == ("NoSuchEntity", f"The role with name {old_name} cannot be found."), (
        f"the replaced role must be deleted, GetRole answered {got!r}"
    )


def _template(path: str) -> str:
    return json.dumps(
        {
            "Resources": {
                "Role": {
                    "Type": "AWS::IAM::Role",
                    "Properties": {"AssumeRolePolicyDocument": _TRUST, "Path": path},
                }
            },
            "Outputs": {"RoleArn": {"Value": {"Fn::GetAtt": ["Role", "Arn"]}}},
        }
    )


def _assert_replaced(rows: list[tuple], old: str) -> str:
    """The update reported a replacement and completed on a new physical id; returns that id."""
    assert _in_order(rows, [("UPDATE_IN_PROGRESS", _REPLACING, None)]), (
        f"the update must report creating a new physical resource: {rows!r}"
    )
    done = [r[2] for r in rows if r[0] == "UPDATE_COMPLETE"]
    assert done and done[-1] != old, f"the update must complete on a new physical id, got {rows!r}"
    return done[-1]


# ----- CloudFormation stack lifecycle helpers -----


def _budget_s(ctx, cap_s: float) -> float:
    """Trim cap_s down to what time this run actually has left, holding back a 5 s margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx) -> bool:
    """Whether the run's own clock, rather than the wait's stated deadline, is what cuts it off."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll(ctx, probe, done, *, cap_s: float, what: str, interval_s: float = 2.0):
    """Call probe repeatedly until done(result) holds; ctx=None marks an unbudgeted teardown wait."""
    timeout_s = cap_s if ctx is None else _budget_s(ctx, cap_s)
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            if ctx is not None and _budget_spent(ctx):
                raise TimeoutError(f"the run's clock ran out waiting for {what}; left ungraded")
            raise AssertionError(f"{what} did not happen inside {timeout_s:.0f}s; last read {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """The (code, message) pair AWS raised for fn(); a quiet success is itself a failing result."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message") or ""
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _stack(cfn, stack_id: str) -> dict:
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]


def _settle(ctx, cfn, stack_id: str) -> dict:
    """The stack's own record once every operation on it, cleanup included, has stopped running."""
    return _poll(
        ctx,
        lambda: _stack(cfn, stack_id),
        lambda s: not s["StackStatus"].endswith("_IN_PROGRESS"),
        cap_s=_STACK_S,
        what=f"stack {stack_id} to settle",
    )


def _physical(cfn, stack_id: str, logical_id: str) -> str:
    return cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical_id)[
        "StackResourceDetail"
    ]["PhysicalResourceId"]


def _events(cfn, stack_id: str) -> list[dict]:
    """All of a stack's events, earliest first; the API itself answers with the newest first."""
    out: list[dict] = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        out.extend(page["StackEvents"])
    return out[::-1]


def _update(ctx, cfn, stack_id: str, logical_id: str, body: str, **kw) -> list[tuple]:
    """Push body through UpdateStack, require UPDATE_COMPLETE, and hand back logical_id's rows.

    A row is (ResourceStatus, ResourceStatusReason, PhysicalResourceId), earliest first.
    """
    before = len(_events(cfn, stack_id))
    cfn.update_stack(StackName=stack_id, TemplateBody=body, **kw)
    stack = _settle(ctx, cfn, stack_id)
    events = _events(cfn, stack_id)[before:]
    failed = [
        (e["LogicalResourceId"], e.get("ResourceStatusReason"))
        for e in events
        if e["ResourceStatus"].endswith("_FAILED")
    ]
    assert stack["StackStatus"] == "UPDATE_COMPLETE", (
        f"the update settled as {stack['StackStatus']!r} ({stack.get('StackStatusReason')!r}); "
        f"failed resources: {failed!r}"
    )
    return [
        (e["ResourceStatus"], e.get("ResourceStatusReason"), e.get("PhysicalResourceId"))
        for e in events
        if e["LogicalResourceId"] == logical_id
    ]


def _in_order(rows: list[tuple], wanted: list[tuple]) -> bool:
    """True once every row in wanted appears inside rows in that sequence; None matches anything."""
    remaining = iter(rows)
    return all(
        any(all(w is None or w == v for w, v in zip(want, row, strict=True)) for row in remaining)
        for want in wanted
    )


def _delete_stack(cfn, stack_name: str) -> None:
    """Teardown: look the stack up by name, delete it by id, and wait out DELETE_COMPLETE."""
    try:
        stack_id = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackId"]
    except ClientError as exc:
        if exc.response["Error"].get("Message") == f"Stack with id {stack_name} does not exist":
            return
        raise
    status = _poll(
        None,
        lambda: _stack(cfn, stack_id)["StackStatus"],
        lambda s: not s.endswith("_IN_PROGRESS"),
        cap_s=_STACK_S,
        what=f"stack {stack_id} to finish before teardown deletes it",
    )
    if status == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    final = _poll(
        None,
        lambda: _stack(cfn, stack_id)["StackStatus"],
        lambda s: s in ("DELETE_COMPLETE", "DELETE_FAILED"),
        cap_s=_STACK_S,
        what=f"stack {stack_id} to delete",
    )
    if final != "DELETE_COMPLETE":
        raise AssertionError(
            f"stack {stack_id} ended {final}: {_stack(cfn, stack_id).get('StackStatusReason')!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
