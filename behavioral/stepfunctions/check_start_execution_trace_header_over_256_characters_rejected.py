"""start-execution-trace-header-over-256-characters-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-trace-header-over-256-characters-rejected"
GROUP = "executions"
SERVICES = ["stepfunctions"]

_TRACE_HEADER_MAX = 256
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_ECHO = json.dumps({"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}})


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


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _machine_deleting(sfn, arn: str) -> None:
    """Delete the state machine and wait until it is DELETING or gone, so no run can start."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 30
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
            raise AssertionError(f"the state machine was still {status!r} 30 s after its delete")
        time.sleep(2)


def _create_machine(sfn, **request) -> str:
    """CreateStateMachine, retried while the service cannot yet assume a role made moments ago."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(**request)["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _settled(sfn, arn: str) -> dict:
    deadline = time.monotonic() + 90
    while True:
        described = sfn.describe_execution(executionArn=arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > deadline:
            raise AssertionError("a Pass-only execution was still RUNNING after 90 s")
        time.sleep(1)


def _listed_once(sfn, machine_arn: str, expected: str) -> set:
    """Execution names ListExecutions returns, polled until ``expected`` is among them."""
    deadline = time.monotonic() + 60
    while True:
        names = {e["name"] for page in sfn.get_paginator("list_executions").paginate(
            stateMachineArn=machine_arn) for e in page["executions"]}
        if expected in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListExecutions never listed the started run; saw {len(names)} other name(s)"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartExecution refuses a 257-character traceHeader and starts nothing, while a 256-character
    header starts an execution that runs to completion and reports that header back.
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-trace-role-")
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    machine_arn = _create_machine(sfn, name=ctx.unique_name("sim2real-trace-sm-"),
                                  definition=_ECHO, roleArn=role_arn,
                                  tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(lambda: _machine_deleting(sfn, machine_arn))

    nonce = uuid.uuid4().hex
    root = f"Root=1-{nonce[:8]}-{nonce[8:]};Sampled=0;Probe="
    at_limit = root.ljust(_TRACE_HEADER_MAX, "a")
    too_long = root.ljust(_TRACE_HEADER_MAX + 1, "b")
    payload = json.dumps({"probe": nonce})

    accepted = sfn.start_execution(stateMachineArn=machine_arn, name=f"at-limit-{nonce}",
                                   input=payload, traceHeader=at_limit)["executionArn"]
    final = _settled(sfn, accepted)
    assert final["status"] == "SUCCEEDED", f"the 256-character run ended {final['status']!r}"
    assert json.loads(final["output"]) == {"probe": nonce}, (
        f"the Pass state returned {final.get('output')!r}, not its input"
    )
    assert final.get("traceHeader") == at_limit, (
        f"DescribeExecution reported a traceHeader of length {len(final.get('traceHeader') or '')}"
        f", expected the {_TRACE_HEADER_MAX}-character header it was started with"
    )

    refused_name = f"over-limit-{nonce}"
    code, message = _refusal(lambda: sfn.start_execution(
        stateMachineArn=machine_arn, name=refused_name, input=payload, traceHeader=too_long))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'traceHeader' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_TRACE_HEADER_MAX}",
    ), f"a 257-character traceHeader was refused with {code!r} / {message!r}"

    refused_arn = accepted.rsplit(":", 1)[0] + ":" + refused_name
    code, message = _refusal(lambda: sfn.describe_execution(executionArn=refused_arn))
    assert (code, message) == (
        "ExecutionDoesNotExist", f"Execution Does Not Exist: '{refused_arn}'",
    ), f"describing the refused execution gave {code!r} / {message!r}"

    names = _listed_once(sfn, machine_arn, f"at-limit-{nonce}")
    assert names == {f"at-limit-{nonce}"}, (
        f"the state machine lists executions {sorted(names)!r}; only the 256-character run started"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
