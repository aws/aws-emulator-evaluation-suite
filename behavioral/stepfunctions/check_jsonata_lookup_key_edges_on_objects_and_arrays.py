"""jsonata-lookup-key-edges-on-objects-and-arrays."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-lookup-key-edges-on-objects-and-arrays"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_STATES_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}

# Each field reads an operand from the execution input, so evaluation happens at run time.
# $exists() wraps lookups that yield undefined, which an Output value cannot carry.
_OUTPUT = {
    "zero": "{% $lookup($states.input.obj, 'zero') %}",
    "nullValue": "{% $lookup($states.input.obj, 'nul') %}",
    "nullExists": "{% $exists($lookup($states.input.obj, 'nul')) %}",
    "missingExists": "{% $exists($lookup($states.input.obj, 'missing')) %}",
    "emptyKey": "{% $lookup($states.input.obj, '') %}",
    "unicodeKey": "{% $lookup($states.input.obj, $states.input.uniKey) %}",
    "dottedKeyExists": "{% $exists($lookup($states.input.obj, 'inner.k')) %}",
    "dottedLiteral": "{% $lookup($states.input.obj, 'a.b') %}",
    "manyObjects": "{% $lookup($states.input.many, 'k') %}",
    "oneObject": "{% $lookup($states.input.one, 'k') %}",
    "emptyArrayExists": "{% $exists($lookup($states.input.none, 'k')) %}",
    "emptyObjectExists": "{% $exists($lookup($states.input.blank, 'k')) %}",
}

_INPUT = {
    "obj": {
        "zero": 0,
        "nul": None,
        "": "blank-key",
        "ü✓": "unicode-key",
        "inner": {"k": 1},
        "a.b": "dotted",
    },
    "uniKey": "ü✓",
    "many": [{"k": 1}, {"j": 9}, {"k": 2}],
    "one": [{"k": "solo"}],
    "none": [],
    "blank": {},
}

_EXPECTED = {
    "zero": 0,
    "nullValue": None,
    "nullExists": True,
    "missingExists": False,
    "emptyKey": "blank-key",
    "unicodeKey": "unicode-key",
    "dottedKeyExists": False,
    "dottedLiteral": "dotted",
    "manyObjects": [1, 2],
    "oneObject": "solo",
    "emptyArrayExists": False,
    "emptyObjectExists": False,
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_machine_and_wait(sfn, arn, budget_s):
    """Delete the state machine and wait until it is gone, or DELETING with nothing running."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            live = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # The role is assumed only by executions; with none running it can be removed.
        if state == "DELETING" and not live:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {state} with {len(live)} execution(s) running")
        time.sleep(2)


def _create_machine(ctx, sfn, definition):
    """A STANDARD state machine under a fresh role; the role may take a moment to be assumable."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-lookup-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_STATES_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-lookup-")
    delay = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(definition),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is not assumable by the service until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    ctx.on_cleanup(lambda a=arn: _delete_machine_and_wait(
        sfn, a, max(10.0, min(45.0, _time_left(ctx) - 5))))
    return arn


def _run_to_end(ctx, sfn, machine_arn, payload):
    """Start one execution and poll DescribeExecution until it leaves RUNNING."""
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn,
        name=ctx.unique_name("run-"),
        input=json.dumps(payload),
    )["executionArn"]
    deadline = time.monotonic() + max(10.0, min(120.0, _time_left(ctx) - 60))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$lookup in a JSONata state returns falsy values and null as values, treats a dotted key as a
    literal name, and over an array of objects returns all matches, one unwrapped, or undefined.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Lookups",
        "States": {"Lookups": {"Type": "Pass", "Output": _OUTPUT, "End": True}},
    }
    machine = _create_machine(ctx, sfn, definition)

    desc = _run_to_end(ctx, sfn, machine, _INPUT)
    assert desc["status"] == "SUCCEEDED", (
        f"every $lookup edge must evaluate; status={desc['status']!r} "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    for field, want in _EXPECTED.items():
        assert field in out, f"output lacks {field!r} ({_OUTPUT[field]}); got keys {sorted(out)!r}"
        assert out[field] == want and type(out[field]) is type(want), (
            f"{_OUTPUT[field]} must give {want!r}, got {out[field]!r}"
        )
    assert set(out) == set(_EXPECTED), f"output keys {sorted(out)!r}, expected {sorted(_EXPECTED)!r}"

    events = sfn.get_execution_history(executionArn=desc["executionArn"])["events"]
    exited = [e for e in events if e["type"] == "PassStateExited"]
    assert len(exited) == 1, f"expected one PassStateExited event, got {[e['type'] for e in events]!r}"
    detail = exited[0]["stateExitedEventDetails"]
    assert detail["name"] == "Lookups", f"the exited state is {detail['name']!r}, expected 'Lookups'"
    assert json.loads(detail["output"]) == out, (
        f"the history's state output {detail['output']!r} must equal the execution output {out!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
