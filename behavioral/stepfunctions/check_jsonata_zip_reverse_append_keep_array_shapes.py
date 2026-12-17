"""jsonata-zip-reverse-append-keep-array-shapes."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-zip-reverse-append-keep-array-shapes"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_STATES_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_ENDED = frozenset({"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"})
_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Shape",
    "States": {
        "Shape": {
            "Type": "Pass",
            "Output": {
                "pairs": "{% $zip($states.input.ids, $states.input.names) %}",
                "pairs_of_one": "{% $zip([$states.input.ids[0]], [$states.input.names[0]]) %}",
                "pairs_with_empty": "{% $zip($states.input.ids, []) %}",
                "reversed": "{% $reverse($states.input.ids) %}",
                "reversed_one": "{% $reverse([$states.input.names[0]]) %}",
                "appended": "{% $append($states.input.head, $states.input.ids) %}",
                "appended_scalars": "{% $append($states.input.head, $states.input.names[0]) %}",
                "appended_empty": "{% $append([], []) %}",
            },
            "End": True,
        },
    },
}

def _budget(ctx, ceiling: float, reserve: float = 20.0) -> float:
    """``ceiling`` seconds, or less when the runner has less left (never under 10 s)."""
    left = ctx.time_left()
    return ceiling if left is None else max(10.0, min(ceiling, left - reserve))


def _drop_role(iam, name: str):
    def undo() -> None:
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
    return undo


def _retire(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine, then read it until Step Functions reports it does not exist.

    A STANDARD machine can stay readable for minutes after its delete; its role must outlive it.
    """
    sfn.delete_state_machine(stateMachineArn=arn)
    stop = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"machine still readable {budget_s:.0f}s after DeleteStateMachine")
        time.sleep(2)


def _build(ctx, iam, sfn) -> str:
    role = ctx.unique_name("sim2real-jarr-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_STATES_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop_role(iam, role))
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-jarr-"), definition=json.dumps(_DEFINITION),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions may not yet be able to assume a role IAM has only just created.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=arn: _retire(sfn, a, _budget(ctx, 360.0, 5.0)))
    return arn


def _execute(ctx, sfn, machine: str, payload: dict) -> dict:
    run_arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    stop = time.monotonic() + _budget(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] in _ENDED:
            return desc
        if time.monotonic() > stop:
            raise AssertionError(f"execution of {payload!r} still {desc['status']!r}")
        time.sleep(1)


def _events(sfn, run_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
    return [event for page in pages for event in page["events"]]



@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $zip pairs arrays up to the shortest one, $reverse flips order and $append joins a
    scalar or array, each keeping one-element and empty results as arrays in a JSONata state.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    machine = _build(ctx, iam, sfn)

    ids = [11, 12, 13]
    names = ["oak", "elm"]
    head = 10
    desc = _execute(ctx, sfn, machine, {"ids": ids, "names": names, "head": head})
    assert desc["status"] == "SUCCEEDED", (
        f"the array execution ended {desc['status']!r}: {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    want = {
        "pairs": [list(p) for p in zip(ids, names)],
        "pairs_of_one": [[ids[0], names[0]]],
        "pairs_with_empty": [],
        "reversed": ids[::-1],
        "reversed_one": [names[0]],
        "appended": [head, *ids],
        "appended_scalars": [head, names[0]],
        "appended_empty": [],
    }
    wrong = {k: out.get(k) for k in want if out.get(k) != want[k]}
    assert not wrong, f"these fields differ from {want!r}: {wrong!r}"
    assert set(out) == set(want), f"output fields {sorted(out)!r}, expected {sorted(want)!r}"

    exits = [e["stateExitedEventDetails"] for e in _events(sfn, desc["executionArn"])
             if e["type"] == "PassStateExited"]
    assert [x["name"] for x in exits] == ["Shape"], f"Pass state exits: {exits!r}"
    assert json.loads(exits[0]["output"]) == out, (
        f"the state's recorded output {exits[0]['output']!r} differs from the execution output"
    )

    _retire(sfn, machine, _budget(ctx, 360.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
