"""jsonata-hash-numeric-algorithm-fails-execution-rejected."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-hash-numeric-algorithm-fails-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

# A deleted STANDARD machine can stay DELETING for minutes before it is gone.
_GONE_WAIT_S = 360.0

_SERVICE_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_STATE = "Fingerprint"
_FIELD = "digest"
_EXPRESSION = "$hash($states.input.text, $states.input.algorithm)"
_WORKFLOW = {
    "QueryLanguage": "JSONata",
    "StartAt": _STATE,
    "States": {
        _STATE: {"Type": "Pass", "Output": {_FIELD: "{% " + _EXPRESSION + " %}"}, "End": True},
    },
}


def _tolerating(undo, *gone_codes):
    """A cleanup that treats only ``gone_codes`` as already deleted and raises on anything else."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _retire_machine(sfn, arn: str) -> None:
    """DeleteStateMachine, then poll DescribeStateMachine to not-found so the role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    limit = time.monotonic() + _GONE_WAIT_S
    delay = 1.0
    while True:
        try:
            current = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > limit:
            raise AssertionError(f"state machine remained {current!r} {_GONE_WAIT_S} s after the delete")
        time.sleep(delay)
        delay = min(delay * 2, 15.0)


def _provision(ctx, sfn) -> str:
    """One STANDARD machine with its own role; the role carries no policy, as Pass needs none."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-halg-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_SERVICE_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_tolerating(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-halg-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_WORKFLOW), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # The trust policy of a fresh role takes a few seconds to reach Step Functions.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=arn: _retire_machine(sfn, a))
    shape = rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(name)}"
    assert re.fullmatch(shape, arn), f"CreateStateMachine returned {arn!r}, not a machine ARN"
    return arn


def _until_done(sfn, machine: str, given: dict) -> dict:
    """Start an execution on ``given`` and poll DescribeExecution until it is no longer RUNNING."""
    execution = sfn.start_execution(stateMachineArn=machine, input=json.dumps(given))["executionArn"]
    assert execution.split(":")[5] == "execution", f"StartExecution returned {execution!r}"
    cutoff = time.monotonic() + 90.0
    while True:
        result = sfn.describe_execution(executionArn=execution)
        if result["status"] != "RUNNING":
            return result
        if time.monotonic() > cutoff:
            raise AssertionError(f"execution on {given!r} had not finished after 90 s")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$hash given a number as its algorithm argument fails the execution with
    States.QueryEvaluationError and no output; the algorithm's name as a string hashes the text.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _provision(ctx, sfn)
    text = ctx.unique_name("ledger-line-")

    hashed = _until_done(sfn, machine, {"text": text, "algorithm": "SHA-256"})
    assert hashed["status"] == "SUCCEEDED", (
        f"a string algorithm must evaluate; status={hashed['status']!r} "
        f"error={hashed.get('error')!r} cause={hashed.get('cause')!r}"
    )
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    assert json.loads(hashed["output"]) == {_FIELD: digest}, (
        f"SHA-256 of the run's text produced {hashed.get('output')!r}, expected {digest!r}"
    )

    broken = _until_done(sfn, machine, {"text": text, "algorithm": 256})
    assert broken["status"] == "FAILED", (
        f"a numeric algorithm must fail the execution; status={broken['status']!r} "
        f"output={broken.get('output')!r}"
    )
    observed = (broken.get("error"), broken.get("cause"))
    expected = (
        "States.QueryEvaluationError",
        f"An error occurred while executing the state '{_STATE}' (entered at the event id #2). "
        f"The JSONata expression '{_EXPRESSION}' specified for the field 'Output/{_FIELD}' threw "
        'an error during evaluation. T0410: Argument 2 of function "hash" does not match '
        "function signature",
    )
    assert observed == expected, f"the numeric algorithm failed with {observed!r}, not {expected!r}"
    assert "output" not in broken, f"the failed execution carried output {broken['output']!r}"

    events = sfn.get_execution_history(executionArn=broken["executionArn"], maxResults=50)["events"]
    names = [e["type"] for e in events]
    assert "PassStateEntered" in names, f"the Pass state was never entered: {names!r}"
    assert "PassStateExited" not in names, f"the failing Pass state still exited: {names!r}"
    final = [e["executionFailedEventDetails"] for e in events if e["type"] == "ExecutionFailed"]
    assert [(d.get("error"), d.get("cause")) for d in final] == [expected], (
        f"the history's ExecutionFailed details were {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
