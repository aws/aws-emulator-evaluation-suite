"""alias-split-weight-zero-routes-no-executions-and-out-of-range-rejected."""
from __future__ import annotations

import json
import time

from botocore.client import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-split-weight-zero-routes-no-executions-and-out-of-range-rejected"
GROUP = "alias-routing"
SERVICES = ["stepfunctions"]

_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)
_TAG = {"key": "sim2real", "value": CHECK}


def _time_left(ctx) -> float:
    """Seconds the runner leaves this check, or 300 s outside a runner's budget."""
    left = ctx.time_left()
    return 300.0 if left is None else left


def _revision(label: str) -> str:
    """A one-state workflow whose output names the revision that ran it."""
    return json.dumps(
        {
            "StartAt": "Stamp",
            "States": {"Stamp": {"Type": "Pass", "Result": {"revision": label}, "End": True}},
        }
    )


def _gone_ok(undo, *codes: str):
    """Cleanup that tolerates only the named not-found codes; every other failure raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _refused_alias(ctx, sfn, fn) -> tuple[str, str]:
    """(code, message) of a refused alias create; an accepted one is cleaned up, then raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    made = answer.get("stateMachineAliasArn")
    if made:
        ctx.on_cleanup(_gone_ok(
            lambda a=made: sfn.delete_state_machine_alias(stateMachineAliasArn=a),
            "ResourceNotFound",
        ))
    raise AssertionError(f"the alias create was expected to be refused but returned {answer!r}")


def _drop_machine(sfn, arn: str, ctx) -> None:
    """Delete the machine, then poll until it is deleting or gone so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 5))
    while True:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still ACTIVE after its delete: {arn}")
        time.sleep(2)


def _finish(sfn, execution_arn: str, ctx) -> dict:
    """Poll one execution until it leaves RUNNING, bounded by the time the check has left."""
    deadline = time.monotonic() + max(10.0, _time_left(ctx) - 30)
    while True:
        seen = sfn.describe_execution(executionArn=execution_arn)
        if seen["status"] != "RUNNING":
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"execution never finished: {seen['status']!r}")
        time.sleep(1)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "plane:control",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A two-version alias accepts weights of 0 and 100 and runs every execution on the 100 side,
    and refuses -1 on the first entry or 101 on the second, leaving only the valid alias behind.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    # Botocore checks the lower bound of an integer locally; this client lets -1 reach the service.
    raw = ctx.client("stepfunctions", config=Config(parameter_validation=False))

    role = ctx.unique_name("sim2real-sfn-split0-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    machine = ctx.unique_name("sim2real-split0-")
    machine_arn = None
    for attempt in range(10):
        try:
            machine_arn = sfn.create_state_machine(
                name=machine, definition=_revision("first"), roleArn=role_arn, tags=[_TAG]
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A role created moments ago is not yet assumable by the service.
            code = exc.response["Error"]["Code"]
            if code != "AccessDeniedException" or attempt == 9 or _time_left(ctx) < 60:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=machine_arn: _drop_machine(sfn, a, ctx))

    first = sfn.publish_state_machine_version(stateMachineArn=machine_arn)["stateMachineVersionArn"]
    ctx.on_cleanup(_gone_ok(
        lambda v=first: sfn.delete_state_machine_version(stateMachineVersionArn=v),
        "ResourceNotFound",
    ))
    sfn.update_state_machine(stateMachineArn=machine_arn, definition=_revision("second"))
    second = sfn.publish_state_machine_version(stateMachineArn=machine_arn)["stateMachineVersionArn"]
    ctx.on_cleanup(_gone_ok(
        lambda v=second: sfn.delete_state_machine_version(stateMachineVersionArn=v),
        "ResourceNotFound",
    ))

    alias = ctx.unique_name("sim2real-split0-live-")
    alias_arn = sfn.create_state_machine_alias(
        name=alias,
        routingConfiguration=[
            {"stateMachineVersionArn": first, "weight": 0},
            {"stateMachineVersionArn": second, "weight": 100},
        ],
    )["stateMachineAliasArn"]
    ctx.on_cleanup(_gone_ok(
        lambda a=alias_arn: sfn.delete_state_machine_alias(stateMachineAliasArn=a),
        "ResourceNotFound",
    ))
    stored = sfn.describe_state_machine_alias(stateMachineAliasArn=alias_arn)["routingConfiguration"]
    expected_routes = sorted(
        [
            {"stateMachineVersionArn": first, "weight": 0},
            {"stateMachineVersionArn": second, "weight": 100},
        ],
        key=lambda r: r["stateMachineVersionArn"],
    )
    got_routes = sorted(stored, key=lambda r: r["stateMachineVersionArn"])
    assert got_routes == expected_routes, f"alias routing stored as {stored!r}"

    # Twelve runs: a router that ignored the zero weight and split evenly passes 1 time in 4096.
    for n in range(12):
        started = sfn.start_execution(stateMachineArn=alias_arn, name=f"via-alias-{n}")
        done = _finish(sfn, started["executionArn"], ctx)
        assert done["status"] == "SUCCEEDED", f"execution {n} ended {done['status']!r}"
        assert done.get("stateMachineVersionArn") == second, (
            f"execution {n} ran on {done.get('stateMachineVersionArn')!r}, "
            "not the version holding all of the weight"
        )
        assert done.get("stateMachineAliasArn") == alias_arn, (
            f"execution {n} reports alias {done.get('stateMachineAliasArn')!r}"
        )
        assert json.loads(done["output"]) == {"revision": "second"}, (
            f"execution {n} produced {done['output']!r}"
        )

    below = ctx.unique_name("sim2real-split0-neg-")
    got = _refused_alias(ctx, sfn, lambda: raw.create_state_machine_alias(
        name=below,
        routingConfiguration=[
            {"stateMachineVersionArn": first, "weight": -1},
            {"stateMachineVersionArn": second, "weight": 100},
        ],
    ))
    want = (
        "ValidationException",
        "1 validation error detected: Value '-1' at 'routingConfiguration.1.member.weight' "
        "failed to satisfy constraint: Member must have value greater than or equal to 0",
    )
    assert got == want, f"weight -1 on the first entry was refused with {got!r}, expected {want!r}"

    above = ctx.unique_name("sim2real-split0-neg-")
    got = _refused_alias(ctx, sfn, lambda: raw.create_state_machine_alias(
        name=above,
        routingConfiguration=[
            {"stateMachineVersionArn": first, "weight": 0},
            {"stateMachineVersionArn": second, "weight": 101},
        ],
    ))
    want = (
        "ValidationException",
        "1 validation error detected: Value '101' at 'routingConfiguration.2.member.weight' "
        "failed to satisfy constraint: Member must have value less than or equal to 100",
    )
    assert got == want, f"weight 101 on the second entry was refused with {got!r}, expected {want!r}"

    listed, token = [], None
    for _ in range(10):
        kwargs = {"stateMachineArn": machine_arn, **({"nextToken": token} if token else {})}
        page = sfn.list_state_machine_aliases(**kwargs)
        listed += [a["stateMachineAliasArn"] for a in page["stateMachineAliases"]]
        token = page.get("nextToken")
        if not token:
            break
    assert listed == [alias_arn], f"aliases after the refused creates: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
