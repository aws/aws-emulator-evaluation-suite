"""jsonata-join-empty-singleton-and-unicode-arrays."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-join-empty-singleton-and-unicode-arrays"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_TRUST_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

# Operands come from the execution input; each pair is (expression, expected string).
_CASES = {
    "emptyNoSep": ("$join($states.input.empty)", ""),
    "emptyWithSep": ("$join($states.input.empty, $states.input.dash)", ""),
    "singleton": ("$join($states.input.single, $states.input.dash)", "only"),
    "defaultSep": ("$join($states.input.letters)", "xyz"),
    "emptySep": ("$join($states.input.letters, '')", "xyz"),
    "multiCharSep": ("$join($states.input.letters, ' | ')", "x | y | z"),
    "emptyItems": ("$join($states.input.blanks, $states.input.comma)", ",,"),
    "bareString": ("$join($states.input.word, $states.input.comma)", "plain"),
    "unicodeItems": ("$join($states.input.cjk, '・')", "東京・大阪"),
    "astralSep": ("$join($states.input.letters, '😀')", "x😀y😀z"),
    "combiningLength": ("$string($length($join($states.input.accents)))", "3"),
}

_INPUT = {
    "empty": [],
    "single": ["only"],
    "letters": ["x", "y", "z"],
    "blanks": ["", "", ""],
    "word": "plain",
    "cjk": ["東京", "大阪"],
    # One precomposed e-acute code point, then e followed by a combining acute accent.
    "accents": ["\u00e9", "e\u0301"],
    "dash": "-",
    "comma": ",",
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found):
    """Run ``undo()`` at cleanup; any code but the named not-found ones propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_machine(sfn, arn, budget_s):
    """Delete the machine; done once it is gone, or DELETING with no execution left running."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    stop_at = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # Only executions assume the role, so none running means the role may go.
        if status == "DELETING" and not running:
            return
        if time.monotonic() > stop_at:
            raise AssertionError(f"state machine {status} with {len(running)} running execution(s)")
        time.sleep(2)


def _machine(ctx, sfn, states):
    """Create a STANDARD JSONata machine; retry only while the new role is not yet assumable."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-sfn-join-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_TRUST_POLICY,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    definition = json.dumps({"QueryLanguage": "JSONata", "StartAt": "Joins", "States": states})
    machine_name = ctx.unique_name("sim2real-sfn-join-")
    pause = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=machine_name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    ctx.on_cleanup(lambda a=arn: _remove_machine(sfn, a, max(10.0, min(45.0, _time_left(ctx) - 5))))
    return arn


def _terminal(ctx, sfn, exec_arn):
    """Poll DescribeExecution until the execution is no longer RUNNING."""
    stop_at = time.monotonic() + max(10.0, min(120.0, _time_left(ctx) - 60))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > stop_at:
            raise AssertionError(f"execution never left RUNNING: {desc!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$join in a JSONata state yields "" for an empty array, the lone element for a singleton,
    wraps a bare string, defaults to no separator, and keeps multi-byte text intact.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    output = {key: "{% " + expr + " %}" for key, (expr, _) in _CASES.items()}
    machine = _machine(ctx, sfn, {"Joins": {"Type": "Pass", "Output": output, "End": True}})

    started = sfn.start_execution(
        stateMachineArn=machine, name=ctx.unique_name("join-"), input=json.dumps(_INPUT)
    )
    desc = _terminal(ctx, sfn, started["executionArn"])
    assert desc["status"] == "SUCCEEDED", (
        f"each $join edge must evaluate; got {desc['status']!r} "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    result = json.loads(desc["output"])
    assert sorted(result) == sorted(_CASES), (
        f"output keys {sorted(result)!r} differ from the {len(_CASES)} cases"
    )
    for key, (expr, want) in _CASES.items():
        assert result[key] == want, f"{expr} must give {want!r}, got {result[key]!r}"

    history = sfn.get_execution_history(executionArn=started["executionArn"])["events"]
    succeeded = [e for e in history if e["type"] == "ExecutionSucceeded"]
    assert len(succeeded) == 1, f"expected one ExecutionSucceeded, got {[e['type'] for e in history]!r}"
    recorded = json.loads(succeeded[0]["executionSucceededEventDetails"]["output"])
    assert recorded == result, (
        f"ExecutionSucceeded output {recorded!r} must match DescribeExecution output {result!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
