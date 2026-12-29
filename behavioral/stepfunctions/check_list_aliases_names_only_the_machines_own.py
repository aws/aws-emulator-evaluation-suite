"""list-aliases-names-only-the-machines-own."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-aliases-names-only-the-machines-own"
GROUP = "aliases"
SERVICES = ["stepfunctions"]

_SUCCEED = json.dumps({"StartAt": "Ok", "States": {"Ok": {"Type": "Succeed"}}})


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_machine(sfn, arn: str) -> None:
    """Delete the machine and read until it is DELETING or gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 60
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine still reads {status!r} 60s after its delete")
        time.sleep(2)


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-alist-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _published_machine(ctx, sfn, role_arn: str) -> tuple[str, str]:
    """(machine ARN, version 1 ARN); a new role is refused until it reaches the service."""
    name = ctx.unique_name("sim2real-behav-alist-")
    delay = 1.0
    for attempt in range(8):
        try:
            made = sfn.create_state_machine(
                name=name, definition=_SUCCEED, roleArn=role_arn, publish=True,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    sm_arn, version_arn = made["stateMachineArn"], made["stateMachineVersionArn"]
    ctx.on_cleanup(_teardown(lambda a=sm_arn: _delete_machine(sfn, a), "StateMachineDoesNotExist"))
    ctx.on_cleanup(_teardown(
        lambda a=version_arn: sfn.delete_state_machine_version(stateMachineVersionArn=a),
        "ResourceNotFound"))
    return sm_arn, version_arn


def _alias(ctx, sfn, label: str, version_arn: str) -> str:
    arn = sfn.create_state_machine_alias(
        name=ctx.unique_name(f"{label}-"),
        routingConfiguration=[{"stateMachineVersionArn": version_arn, "weight": 100}],
    )["stateMachineAliasArn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: sfn.delete_state_machine_alias(stateMachineAliasArn=a), "ResourceNotFound"))
    return arn


def _aliases(sfn, sm_arn: str) -> list:
    listed, token = [], None
    while True:
        page = sfn.list_state_machine_aliases(
            stateMachineArn=sm_arn, **({"nextToken": token} if token else {})
        )
        listed.extend(page["stateMachineAliases"])
        token = page.get("nextToken")
        if not token:
            return listed


def _listing_once(ctx, sfn, sm_arn: str, settled) -> list:
    """The machine's alias entries once ``settled`` holds for their ARNs; lists may lag writes."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        entries = _aliases(sfn, sm_arn)
        if settled([e["stateMachineAliasArn"] for e in entries]):
            return entries
        if time.monotonic() > deadline:
            raise AssertionError(f"the alias list never settled in {cap:.0f}s: {entries!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListStateMachineAliases on a machine ARN lists exactly that machine's aliases, never one
    another machine owns, and drops an alias once it is deleted.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_ListStateMachineAliases.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _execution_role(ctx)
    own_arn, own_v1 = _published_machine(ctx, sfn, role_arn)
    other_arn, other_v1 = _published_machine(ctx, sfn, role_arn)

    oldest = _alias(ctx, sfn, "oldest", own_v1)
    foreign = _alias(ctx, sfn, "foreign", other_v1)
    middle = _alias(ctx, sfn, "middle", own_v1)
    newest = _alias(ctx, sfn, "newest", own_v1)
    created = {newest, middle, oldest}

    entries = _listing_once(ctx, sfn, own_arn, lambda arns: created <= set(arns))
    arns = [e["stateMachineAliasArn"] for e in entries]
    assert foreign not in arns, "the machine's alias list holds an alias of another machine"
    assert sorted(arns) == sorted(created), (
        f"the machine lists aliases {sorted(arns)!r}, expected exactly {sorted(created)!r}"
    )
    assert all(a.startswith(f"{own_arn}:") for a in arns), (
        f"a listed alias ARN does not qualify the machine's own ARN: {arns!r}"
    )

    others = _listing_once(ctx, sfn, other_arn, lambda found: foreign in found)
    assert [e["stateMachineAliasArn"] for e in others] == [foreign], (
        f"the other machine lists {[e['stateMachineAliasArn'] for e in others]!r}, "
        "expected only its own alias"
    )

    sfn.delete_state_machine_alias(stateMachineAliasArn=middle)
    after = _listing_once(ctx, sfn, own_arn, lambda found: middle not in found)
    assert sorted(e["stateMachineAliasArn"] for e in after) == sorted({newest, oldest}), (
        f"after the delete the machine lists {[e['stateMachineAliasArn'] for e in after]!r}, "
        "expected the two remaining aliases"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
