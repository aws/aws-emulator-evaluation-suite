"""jsonata-contains-empty-unicode-and-literal-pattern-edges."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-contains-empty-unicode-and-literal-pattern-edges"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ROLE_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_IN = "$states.input"
# name -> (expression, expected boolean); every operand string is read from the input.
_PROBES = {
    "emptyInEmpty": (f"$contains({_IN}.empty, {_IN}.empty)", True),
    "emptyInText": (f"$contains({_IN}.word, {_IN}.empty)", True),
    "textInEmpty": (f"$contains({_IN}.empty, {_IN}.ch)", False),
    "whole": (f"$contains({_IN}.word, {_IN}.word)", True),
    "longerThanText": (f"$contains({_IN}.word, {_IN}.wordPlus)", False),
    "caseSensitive": (f"$contains({_IN}.word, {_IN}.upper)", False),
    "sharpS": (f"$contains({_IN}.street, {_IN}.eszett)", True),
    "sharpSNotFolded": (f"$contains({_IN}.street, {_IN}.doubleS)", False),
    "astral": (f"$contains({_IN}.emoji, {_IN}.face)", True),
    "noNormalisation": (f"$contains({_IN}.decomposed, {_IN}.composed)", False),
    "dotIsLiteral": (f"$contains({_IN}.word, {_IN}.dot)", False),
    "dotPresent": (f"$contains({_IN}.dotted, {_IN}.dot)", True),
    "regexDot": (f"$contains({_IN}.word, /./)", True),
}

_INPUT = {
    "empty": "",
    "word": "kayak",
    "wordPlus": "kayaks",
    "upper": "KAYAK",
    "ch": "k",
    "street": "Straße",
    "eszett": "ß",
    "doubleS": "ss",
    "emoji": "go 🚀 now",
    "face": "🚀",
    # e followed by a combining acute, against the single precomposed e-acute.
    "decomposed": "cafe\u0301",
    "composed": "\u00e9",
    "dot": ".",
    "dotted": "v1.2",
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found):
    """Cleanup wrapper for ``undo``; returns on the named not-found codes and raises otherwise."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire_machine(sfn, arn, budget_s):
    """Delete the machine and wait until it is gone, or DELETING with no execution running."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    end = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            runs = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # Only a running execution still assumes the role.
        if status == "DELETING" and not runs:
            return
        if time.monotonic() > end:
            raise AssertionError(f"state machine {status} with {len(runs)} running execution(s)")
        time.sleep(2)


def _standard_machine(ctx, sfn, definition):
    """Create the machine under its own role, retrying while IAM propagates that role."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-contains-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ROLE_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-contains-")
    wait = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(wait)
            wait = min(wait * 2, 8.0)
    ctx.on_cleanup(lambda a=arn: _retire_machine(sfn, a, max(10.0, min(45.0, _time_left(ctx) - 5))))
    return arn


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$contains in a JSONata state matches the empty string everywhere, compares code points with
    no case folding or normalisation, and reads a string pattern literally but /./ as a regex.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    output = {key: "{% " + expr + " %}" for key, (expr, _) in _PROBES.items()}
    machine = _standard_machine(ctx, sfn, {
        "QueryLanguage": "JSONata",
        "StartAt": "Probe",
        "States": {"Probe": {"Type": "Pass", "Output": output, "End": True}},
    })

    exec_arn = sfn.start_execution(
        stateMachineArn=machine, name=ctx.unique_name("contains-"), input=json.dumps(_INPUT),
    )["executionArn"]
    end = time.monotonic() + max(10.0, min(120.0, _time_left(ctx) - 60))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > end:
            raise AssertionError(f"execution never finished: {desc!r}")
        time.sleep(1)
    assert desc["status"] == "SUCCEEDED", (
        f"every $contains edge must evaluate; got {desc['status']!r} "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    answers = json.loads(desc["output"])
    assert set(answers) == set(_PROBES), f"output keys {sorted(answers)!r}, expected {sorted(_PROBES)!r}"
    for key, (expr, want) in _PROBES.items():
        assert answers[key] is want, f"{expr} must be {want!r}, got {answers[key]!r}"

    events = sfn.get_execution_history(executionArn=exec_arn, reverseOrder=True)["events"]
    final = events[0]
    assert final["type"] == "ExecutionSucceeded", f"last history event is {final['type']!r}"
    assert json.loads(final["executionSucceededEventDetails"]["output"]) == answers, (
        f"ExecutionSucceeded output {final['executionSucceededEventDetails']['output']!r} "
        f"differs from DescribeExecution output {answers!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
