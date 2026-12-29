"""describe-execution-grant-on-state-machine-arn-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-execution-grant-on-state-machine-arn-rejected"
GROUP = "authorization-denial"
SERVICES = ["stepfunctions"]

_SESSION = "sim2real-behav-exec-reader"
_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
_PASS = json.dumps({"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}})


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


def _role(ctx, iam, prefix: str, principal: dict) -> tuple[str, str]:
    """(name, ARN) of a new role trusting ``principal``; its inline policies go with it."""
    name = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop() -> None:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchEntity"))
    return name, arn


def _retry(code: str, call, *, attempts: int = 10):
    """``call()``, retried with backoff while it answers ``code``: IAM changes propagate."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)


def _machine(ctx, sfn, role_arn: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-behav-dxscope-")
    arn = _retry("AccessDeniedException", lambda: sfn.create_state_machine(
        name=name, definition=_PASS, roleArn=role_arn,
        tags=[{"key": "sim2real", "value": CHECK}],
    ))["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _delete_machine(sfn, a), "StateMachineDoesNotExist"))
    return name, arn


def _run_to_end(ctx, sfn, sm_arn: str, payload: dict) -> str:
    arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.stop_execution(executionArn=a),
                             "ExecutionDoesNotExist"))
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        status = sfn.describe_execution(executionArn=arn)["status"]
        if status in _TERMINAL:
            assert status == "SUCCEEDED", f"the execution ended {status!r}"
            return arn
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution was still {status!r} after {cap:.0f}s")
        time.sleep(1)


def _grant(iam, role_name: str, resources: list) -> None:
    iam.put_role_policy(
        RoleName=role_name, PolicyName="reader",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["states:DescribeStateMachine", "states:DescribeExecution"],
                "Resource": resources,
            }],
        }),
    )


def _as_role(ctx, role_arn: str):
    sts = ctx.client("sts")
    creds = _retry("AccessDenied", lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName=_SESSION,
    ))["Credentials"]
    return ctx.client("stepfunctions", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _refusal(region: str, call) -> tuple[str, str]:
    """(code, message) of the refusal, the message without the authorization-details pointer
    AWS may append, whose two copies of one per-request id are checked against each other."""
    try:
        result = call()
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        raise AssertionError(f"expected the call to be refused, but it returned {result!r}")
    found = re.search(r"\. Go to \S+ for complete details, .*: ([a-z0-9]+)$", message)
    if found:
        ref = found.group(1)
        pointer = (
            f". Go to https://{region}.console.aws.amazon.com/iam/home?region={region}"
            f"#/authorization-details/{ref} for complete details, or call the "
            f"GetRequestAuthorizationDetails API with the following authorization id: {ref}"
        )
        assert message.endswith(pointer), f"the authorization-details pointer reads {message!r}"
        message = message[: -len(pointer)]
    return code, message


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeExecution is authorized on the execution ARN: a grant naming only the state
    machine ARN is refused with AccessDeniedException; a twin grant on execution:<machine>:* serves it.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concept-create-iam-advanced.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    _, exec_role = _role(ctx, iam, "sim2real-behav-dxscope-run-",
                         {"Service": "states.amazonaws.com"})
    sm_name, sm_arn = _machine(ctx, sfn, exec_role)
    _, other_arn = _machine(ctx, sfn, exec_role)
    payload = {"order": "dx-1", "lines": 2}
    exec_arn = _run_to_end(ctx, sfn, sm_arn, payload)
    other_exec = _run_to_end(ctx, sfn, other_arn, {"order": "dx-2"})

    executions = f"arn:aws:states:{ctx.region}:{ctx.account}:execution:{sm_name}:*"
    root = {"AWS": f"arn:aws:iam::{ctx.account}:root"}
    narrow_name, narrow_arn = _role(ctx, iam, "sim2real-behav-dxscope-sm-", root)
    _grant(iam, narrow_name, [sm_arn])
    wide_name, wide_arn = _role(ctx, iam, "sim2real-behav-dxscope-ex-", root)
    _grant(iam, wide_name, [sm_arn, executions])
    narrow = _as_role(ctx, narrow_arn)
    wide = _as_role(ctx, wide_arn)

    # Positive control: the state-machine grant does authorize the state machine read.
    machine = _retry("AccessDeniedException",
                     lambda: narrow.describe_state_machine(stateMachineArn=sm_arn))
    assert machine["stateMachineArn"] == sm_arn, (
        f"DescribeStateMachine through the grant named {machine['stateMachineArn']!r}"
    )

    def denial(role_name: str, resource: str) -> tuple[str, str]:
        caller = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION}"
        return ("AccessDeniedException",
                f"User: {caller} is not authorized to perform: states:DescribeExecution on "
                f"resource: {resource} because no identity-based policy allows the "
                f"states:DescribeExecution action")

    got = _refusal(ctx.region, lambda: narrow.describe_execution(executionArn=exec_arn))
    assert got == denial(narrow_name, exec_arn), (
        f"a grant on the state machine ARN answered DescribeExecution with {got!r}, "
        f"expected {denial(narrow_name, exec_arn)!r}"
    )

    # The twin grant that also names the machine's executions serves the identical call.
    described = _retry("AccessDeniedException",
                       lambda: wide.describe_execution(executionArn=exec_arn))
    assert (described["executionArn"], described["stateMachineArn"]) == (exec_arn, sm_arn), (
        f"DescribeExecution returned {(described['executionArn'], described['stateMachineArn'])!r}"
    )
    assert described["status"] == "SUCCEEDED", f"the execution reads as {described['status']!r}"
    assert json.loads(described["input"]) == payload, (
        f"the execution's input reads as {described['input']!r}, expected {payload!r}"
    )

    # The execution grant is scoped to one machine's name: another machine's run stays refused.
    got_other = _refusal(ctx.region, lambda: wide.describe_execution(executionArn=other_exec))
    assert got_other == denial(wide_name, other_exec), (
        f"an execution of another machine answered {got_other!r}, "
        f"expected {denial(wide_name, other_exec)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
