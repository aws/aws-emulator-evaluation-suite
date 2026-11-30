"""list-state-machines-item-agrees-with-describe-for-each-type."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-state-machines-item-agrees-with-describe-for-each-type"
GROUP = "state-machines"
SERVICES = ["stepfunctions"]

_TAG = [{"key": "sim2real", "value": CHECK}]
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_PASS_ONLY = {"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}}
#: Each listed member and how the list item's value must relate to DescribeStateMachine's.
_MEMBERS = ("stateMachineArn", "name", "type", "creationDate")


def _gone_ok(undo, *codes):
    """Run ``undo``; only the named not-found codes count as already gone."""
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return call


def _make_role(ctx, iam) -> str:
    role = ctx.unique_name("sim2real-sfnlist-role-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    return arn


def _make_machine(ctx, sfn, role_arn: str, kind: str) -> str:
    """Create a Pass-only machine of ``kind``, retrying while the new role propagates to IAM."""
    name = ctx.unique_name(f"sim2real-sfnlist-{kind.lower()}-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_PASS_ONLY), roleArn=role_arn, type=kind,
                tags=_TAG,
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A freshly created role is not yet assumable by the service principal.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    ctx.on_cleanup(_gone_ok(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                            "StateMachineDoesNotExist"))
    return arn


def _listed(sfn, wanted: set[str]) -> dict[str, dict]:
    """Every list item whose ARN is in ``wanted``, across all pages."""
    found = {}
    for page in sfn.get_paginator("list_state_machines").paginate():
        for item in page["stateMachines"]:
            if item["stateMachineArn"] in wanted:
                found[item["stateMachineArn"]] = item
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For a STANDARD and an EXPRESS machine, the ListStateMachines item and DescribeStateMachine
    agree on ARN, name, type and creation date, so a listing can stand in for a describe.
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    role_arn = _make_role(ctx, iam)
    arns = {kind: _make_machine(ctx, sfn, role_arn, kind) for kind in ("STANDARD", "EXPRESS")}

    deadline = time.monotonic() + 60
    while True:
        # A listing may lag the creates; poll until both machines are listed.
        items = _listed(sfn, set(arns.values()))
        if len(items) == 2 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert set(items) == set(arns.values()), (
        f"ListStateMachines listed {len(items)} of the 2 machines just created"
    )

    for kind, arn in arns.items():
        item = items[arn]
        described = sfn.describe_state_machine(stateMachineArn=arn)
        assert described["type"] == kind, (
            f"DescribeStateMachine type is {described['type']!r}, expected {kind!r}"
        )
        for member in _MEMBERS:
            assert item[member] == described[member], (
                f"{kind}: ListStateMachines {member}={item[member]!r} but "
                f"DescribeStateMachine {member}={described[member]!r}"
            )
        assert set(item) == set(_MEMBERS), (
            f"{kind}: the list item carries members {sorted(item)}, expected {sorted(_MEMBERS)}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
