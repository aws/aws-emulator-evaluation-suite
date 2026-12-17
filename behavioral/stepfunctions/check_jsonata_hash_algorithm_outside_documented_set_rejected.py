"""jsonata-hash-algorithm-outside-documented-set-rejected."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-hash-algorithm-outside-documented-set-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_EXPR = "$hash($states.input.text, $states.input.algorithm)"
_STATES_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_FINISHED = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")


def _quiet_if_absent(undo, absent_code):
    """A cleanup that raises on any failure except ``absent_code``."""
    def do_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != absent_code:
                raise
    return do_undo


def _digest_machine(ctx):
    """A role the service assumes and a STANDARD machine whose one Pass state hashes its input."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-hashalg-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_STATES_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet_if_absent(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    definition = {"QueryLanguage": "JSONata", "StartAt": "Digest", "States": {"Digest": {
        "Type": "Pass", "Output": {"digest": "{% " + _EXPR + " %}"}, "End": True}}}
    attempt = 0
    while True:
        attempt += 1
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-hashalg-"), definition=json.dumps(definition),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # The new role's trust policy reaches the service a few seconds after CreateRole.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt >= 10:
                raise
            time.sleep(2)
    ctx.on_cleanup(_quiet_if_absent(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                                    "StateMachineDoesNotExist"))
    return arn


def _execute(ctx, machine_arn, payload):
    """Run one execution and return its terminal DescribeExecution and its history events."""
    sfn = ctx.client("stepfunctions")
    exec_arn = sfn.start_execution(stateMachineArn=machine_arn,
                                   input=json.dumps(payload))["executionArn"]
    left = ctx.time_left()
    limit_s = 90.0 if left is None else max(15.0, min(90.0, left - 30))
    deadline = time.monotonic() + limit_s
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _FINISHED:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} after {limit_s:.0f}s")
        time.sleep(1)
    events = [e for page in sfn.get_paginator("get_execution_history").paginate(
        executionArn=exec_arn) for e in page["events"]]
    return desc, events


def _cause(algorithm: str) -> str:
    return (
        "An error occurred while executing the state 'Digest' (entered at the event id #2). "
        f"The JSONata expression '{_EXPR}' specified for the field 'Output/digest' threw an "
        f"error during evaluation. D3137: Hash algorithm '{algorithm}' must be one of SHA-1, "
        "SHA-384, SHA-256, SHA-512, MD5"
    )


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$hash accepts only the documented algorithm names, case-sensitively: 'SHA-256' digests the
    text, while 'sha-256' and 'SHA-224' fail the execution with States.QueryEvaluationError.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    text = "ledger-entry-7"
    machine = _digest_machine(ctx)

    good, good_events = _execute(ctx, machine, {"text": text, "algorithm": "SHA-256"})
    assert good["status"] == "SUCCEEDED", (
        f"'SHA-256' must evaluate; status={good['status']!r} cause={good.get('cause')!r}"
    )
    want = hashlib.sha256(text.encode("utf-8")).hexdigest()
    got = json.loads(good["output"])
    assert got == {"digest": want}, f"'SHA-256' gave {got!r}, expected {{'digest': {want!r}}}"
    assert any(e["type"] == "PassStateExited" for e in good_events), (
        f"the control's history lacks PassStateExited: {[e['type'] for e in good_events]!r}"
    )

    for algorithm in ("sha-256", "SHA-224"):
        bad, events = _execute(ctx, machine, {"text": text, "algorithm": algorithm})
        assert (bad["status"], bad.get("error"), bad.get("cause")) == (
            "FAILED", "States.QueryEvaluationError", _cause(algorithm)
        ), (
            f"{algorithm!r}: status={bad['status']!r} error={bad.get('error')!r} "
            f"cause={bad.get('cause')!r}"
        )
        assert bad.get("output") is None, f"{algorithm!r} left output {bad.get('output')!r}"
        kinds = [e["type"] for e in events]
        assert "PassStateExited" not in kinds, f"{algorithm!r}: the state exited anyway: {kinds!r}"
        failed = [e["executionFailedEventDetails"] for e in events if e["type"] == "ExecutionFailed"]
        assert failed == [{"error": "States.QueryEvaluationError", "cause": _cause(algorithm)}], (
            f"{algorithm!r}: history records the failure as {failed!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
