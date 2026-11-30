"""create-state-machine-alias-version-arn-of-257-chars-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-state-machine-alias-version-arn-of-257-chars-rejected"
GROUP = "negative-classes"
SERVICES = ["stepfunctions"]

_ARN_LIMIT = 256
_FLOW = json.dumps({"StartAt": "Only", "States": {"Only": {"Type": "Pass", "Result": "v", "End": True}}})
_ASSUME = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
)


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted although it should be refused: {answer!r}")


def _teardown(undo, *gone_codes):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _drop_state_machine(sfn, arn: str) -> None:
    """Delete the state machine, then wait a bounded while for it to leave DELETING."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(8):
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status != "DELETING":
            raise AssertionError(f"after its delete the state machine is {status!r}")
        time.sleep(4)
    # It never ran an execution, so nothing left in DELETING still assumes its role.


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-aliasarn-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_ASSUME, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _create_flow(sfn, name: str, role_arn: str) -> str:
    """CreateStateMachine, retried while a just-created role is not yet usable."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, definition=_FLOW, roleArn=role_arn, tags=[{"key": "sim2real", "value": CHECK}]
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2**attempt, 15))
    raise AssertionError("unreachable")


def _alias_arns(sfn, sm_arn: str) -> set:
    arns, token = set(), None
    while True:
        page = sfn.list_state_machine_aliases(stateMachineArn=sm_arn, **({"nextToken": token} if token else {}))
        arns |= {a["stateMachineAliasArn"] for a in page["stateMachineAliases"]}
        token = page.get("nextToken")
        if not token:
            return arns


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStateMachineAlias refuses a 257-character stateMachineVersionArn on its length alone,
    while a 256-character one passes that bound and is refused only as no valid version ARN.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _make_role(ctx, ctx.client("iam"))
    sm_arn = _create_flow(sfn, ctx.unique_name("sim2real-aliasarn-sm-"), role_arn)
    ctx.on_cleanup(_teardown(lambda a=sm_arn: _drop_state_machine(sfn, a), "StateMachineDoesNotExist"))
    version_arn = sfn.publish_state_machine_version(stateMachineArn=sm_arn)["stateMachineVersionArn"]
    ctx.on_cleanup(
        _teardown(lambda v=version_arn: sfn.delete_state_machine_version(stateMachineVersionArn=v), "ResourceNotFound")
    )

    kept = ctx.unique_name("sim2real-keep-")
    kept_arn = sfn.create_state_machine_alias(
        name=kept, routingConfiguration=[{"stateMachineVersionArn": version_arn, "weight": 100}]
    )["stateMachineAliasArn"]
    ctx.on_cleanup(
        _teardown(lambda a=kept_arn: sfn.delete_state_machine_alias(stateMachineAliasArn=a), "ResourceNotFound")
    )

    # Same state machine, a version number padded so the ARN lands on and one past the bound.
    base = f"{sm_arn}:"
    edge_arn = base + "9" * (_ARN_LIMIT - len(base))
    over_arn = base + "9" * (_ARN_LIMIT + 1 - len(base))
    assert (len(edge_arn), len(over_arn)) == (_ARN_LIMIT, _ARN_LIMIT + 1), (
        f"built ARNs of {len(edge_arn)} and {len(over_arn)} characters"
    )

    edge_name = ctx.unique_name("sim2real-edge-")
    got_edge = _refusal(
        lambda: sfn.create_state_machine_alias(
            name=edge_name, routingConfiguration=[{"stateMachineVersionArn": edge_arn, "weight": 100}]
        )
    )
    assert got_edge == (
        "ValidationException",
        f"Routing configuration must contain state machine version ARNs. Received: [{edge_arn}]",
    ), f"a 256-character ARN that is no version ARN was answered with {got_edge!r}"

    over_name = ctx.unique_name("sim2real-over-")
    got_over = _refusal(
        lambda: sfn.create_state_machine_alias(
            name=over_name, routingConfiguration=[{"stateMachineVersionArn": over_arn, "weight": 100}]
        )
    )
    assert got_over == (
        "ValidationException",
        f"1 validation error detected: Value '{over_arn}' at "
        "'routingConfiguration.1.member.stateMachineVersionArn' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_ARN_LIMIT}",
    ), f"a 257-character version ARN was answered with {got_over!r}"

    present = _alias_arns(sfn, sm_arn)
    refused = {f"{sm_arn}:{edge_name}", f"{sm_arn}:{over_name}"}
    assert kept_arn in present, f"the accepted alias is missing from the listing of {len(present)} alias(es)"
    assert not present & refused, f"{len(present & refused)} refused alias(es) were listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
