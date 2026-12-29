"""jsonata-positional-and-context-bindings-number-filter-and-join-input."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-positional-and-context-bindings-number-filter-and-join-input"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}

_INPUT = {
    "items": ["w", "x", "y", "z", "v"],
    "people": [{"id": 1, "name": "ann"}, {"id": 2, "name": "bo"}, {"id": 3, "name": "cy"}],
    "pets": [{"owner": 2, "name": "rex"}, {"owner": 1, "name": "tom"}, {"owner": 2, "name": "kit"}],
}

def _machine_arn_pattern(ctx, name: str) -> str:
    """The full shape of this account's state machine ARN for ``name`` in the run's Region."""
    return (rf"arn:[^:]+:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
            rf":stateMachine:{re.escape(name)}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_role_once_machines_gone(iam, sfn, role_name: str, machines: list) -> None:
    """Delete the role only after every state machine using it reads as gone."""
    # A deleted state machine stays readable, DELETING, for a while after the call returns.
    deadline = time.monotonic() + 240
    pending = list(machines)
    while pending:
        still = []
        for arn in pending:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
                continue
            still.append(arn)
        pending = still
        if not pending:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(pending)} state machine(s) still readable 240 s after DeleteStateMachine;"
                " the role is kept"
            )
        time.sleep(2)
    iam.delete_role(RoleName=role_name)


def _express(ctx, sfn, iam, output_expr: str) -> str:
    """An EXPRESS state machine of one JSONata Pass state whose Output is ``output_expr``."""
    role_name = ctx.unique_name("sim2real-behav-sfn-bind-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(_teardown(
        lambda n=role_name, m=machines: _delete_role_once_machines_gone(iam, sfn, n, m),
        "NoSuchEntity",
    ))
    if not re.fullmatch(rf"arn:[^:]+:iam::{re.escape(ctx.account)}:role/{re.escape(role_name)}",
                        role_arn):
        raise AssertionError(f"CreateRole returned {role_arn!r}, not this account's role ARN")
    definition = json.dumps({
        "QueryLanguage": "JSONata",
        "StartAt": "Bind",
        "States": {"Bind": {"Type": "Pass", "Output": "{% " + output_expr + " %}", "End": True}},
    })
    name = ctx.unique_name("sim2real-behav-sfn-bind-")
    delay = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # A role created moments ago is refused until IAM lets states.amazonaws.com assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                                 "StateMachineDoesNotExist"))
        machines.append(arn)
        if not re.fullmatch(_machine_arn_pattern(ctx, name), arn):
            raise AssertionError(f"CreateStateMachine returned {arn!r}, not the ARN of {name!r}")
        return arn
    raise AssertionError("unreachable: the create loop returns or raises")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A JSONata path binds each item's index with # and each item with @, so a state can number
    input items, filter them by position and join two input arrays on a key.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    expr = (
        "{'numbered': $states.input.items#$i.{'at': $i, 'item': $},"
        " 'evenPositions': $states.input.items#$i[$i % 2 = 0],"
        " 'owned': $states.input.people@$p.$states.input.pets@$q[$q.owner = $p.id]"
        ".{'who': $p.name, 'pet': $q.name}}"
    )
    arn = _express(ctx, sfn, iam, expr)
    resp = sfn.start_sync_execution(stateMachineArn=arn, input=json.dumps(_INPUT))
    assert resp["status"] == "SUCCEEDED", (
        f"execution ended {resp['status']!r}: {resp.get('error')!r} {resp.get('cause')!r}"
    )
    got = json.loads(resp["output"])

    items = _INPUT["items"]
    want_numbered = [{"at": i, "item": v} for i, v in enumerate(items)]
    assert got.get("numbered") == want_numbered, (
        f"numbered items were {got.get('numbered')!r}, expected {want_numbered!r}"
    )
    want_even = [v for i, v in enumerate(items) if i % 2 == 0]
    assert got.get("evenPositions") == want_even, (
        f"even positions gave {got.get('evenPositions')!r}, expected {want_even!r}"
    )
    want_owned = [{"who": p["name"], "pet": q["name"]}
                  for p in _INPUT["people"] for q in _INPUT["pets"] if q["owner"] == p["id"]]
    assert got.get("owned") == want_owned, (
        f"the join gave {got.get('owned')!r}, expected {want_owned!r}"
    )
    assert set(got) == {"numbered", "evenPositions", "owned"}, f"output keys {sorted(got)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
