"""refarch-sfn-duplicate-execution-name-after-terminal-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sfn-duplicate-execution-name-after-terminal-rejected"
GROUP = "job-poller-execution"
SERVICES = ["stepfunctions", "lambda"]

_SUBMIT_SRC = 'def main(event, context):\n    return {"id": event["id"], "status": "SUCCEEDED"}\n'
_CHECK_SRC = (
    'def main(event, context):\n'
    '    if event["status"] == "SUCCEEDED":\n'
    '        return {"status": "SUCCEEDED", "id": event["id"]}\n'
    '    else:\n'
    '        return {"status": "FAILED", "id": event["id"]}\n'
)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once an execution reaches a terminal state, re-issuing StartExecution with the same name is
    rejected with ExecutionAlreadyExists even for byte-identical input: the idempotency is
    state-dependent, not input-dependent.
    """
    sfn = ctx.client("stepfunctions")

    lambda_role = _create_role(ctx, "lambda.amazonaws.com", [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": "*"}])
    sfn_role = _create_role(ctx, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": "*"}])
    # IAM role/policy propagation exposes no condition to poll, so it is absorbed at first use by
    # bounded retries rather than a fixed sleep: _create_lambda_function retries the "role cannot be
    # assumed by Lambda" InvalidParameterValueException, and _execute_past_assume_race retries the
    # states.amazonaws.com assume-role race.

    submit_arn = _create_lambda_function(ctx, _SUBMIT_SRC, lambda_role)
    check_arn = _create_lambda_function(ctx, _CHECK_SRC, lambda_role)
    sm_arn = _create_state_machine(
        ctx, _poller_definition(submit_arn, check_arn, wait_seconds=20, timeout_seconds=300), sfn_role,
    )
    _execute_past_assume_race(ctx, sm_arn, {"id": "sim2real-barrier"})

    payload = json.dumps({"id": "sim2real-job-dup"})
    exec_name = ctx.unique_name("sim2real-exec-")
    first = sfn.start_execution(stateMachineArn=sm_arn, name=exec_name, input=payload)

    # POSITIVE CONTROL, in the same file and with the same bytes: while RUNNING the duplicate is an
    # idempotent 200. Without this the rejection below could be an emulator rejecting every duplicate.
    running = sfn.describe_execution(executionArn=first["executionArn"])
    assert running["status"] == "RUNNING", (
        f"the control needs the execution still open; it is already {running['status']!r}"
    )
    control = sfn.start_execution(stateMachineArn=sm_arn, name=exec_name, input=payload)
    assert control["executionArn"] == first["executionArn"], (
        f"while RUNNING, the identical duplicate must be an idempotent 200 returning the same ARN; "
        f"got {control['executionArn']!r}"
    )

    final = _wait_execution_terminal(ctx, first["executionArn"], timeout_s=180.0)
    assert final["status"] == "SUCCEEDED", (
        f"the execution must reach a terminal state before the boundary is measured; got "
        f"{final['status']!r} cause={(final.get('cause') or '')[:200]!r}"
    )

    # THE NEGATIVE: identical bytes, terminal state.
    code, message = _error_code_and_message(
        lambda: sfn.start_execution(stateMachineArn=sm_arn, name=exec_name, input=payload)
    )
    assert code == "ExecutionAlreadyExists", (
        f"after the execution is terminal the SAME name and the SAME input must be rejected with "
        f"ExecutionAlreadyExists; got {code!r}"
    )
    expected_message = f"Execution Already Exists: '{first['executionArn']}'"
    assert message == expected_message, f"expected the message {expected_message!r}, got {message!r}"

    # Effect absent: the rejection created nothing.
    matching = [e for e in _list_all_executions(ctx, sm_arn) if e["name"] == exec_name]
    assert len(matching) == 1, (
        f"the rejected call must not have created a second execution; ListExecutions returned "
        f"{len(matching)} for name {exec_name!r}"
    )
    assert matching[0]["status"] == "SUCCEEDED", (
        f"the surviving execution is the original, still terminal; got {matching[0]['status']!r}"
    )

    # And a DIFFERENT name with the same input is accepted, so the rejection is attributable to the
    # name and not to the state machine having become unusable.
    fresh_name = ctx.unique_name("sim2real-exec-")
    fresh = sfn.start_execution(stateMachineArn=sm_arn, name=fresh_name, input=payload)
    assert fresh["executionArn"] != first["executionArn"], (
        f"a fresh name must start a NEW execution; got {fresh['executionArn']!r}"
    )
    ctx.on_cleanup(lambda: sfn.stop_execution(executionArn=fresh["executionArn"]))

# ===== helpers =====
_LAMBDA_RETRY = [{
    "ErrorEquals": ["Lambda.ClientExecutionTimeoutException", "Lambda.ServiceException",
                    "Lambda.AWSLambdaException", "Lambda.SdkClientException",
                    "Lambda.TooManyRequestsException"],
    "IntervalSeconds": 2, "MaxAttempts": 3, "BackoffRate": 2,
}]


def _poller_definition(submit_arn, check_arn, *, wait_seconds, timeout_seconds, retry=True):
    """The job-poller ASL: submit -> wait -> check -> choice, Default looping back to wait.

    `retry` reproduces the Retry block aws-cdk-lib's tasks.LambdaInvoke emits by default
    (retryOnServiceExceptions); the definition declares no Retry of its own.
    """
    def task(arn, nxt=None):
        st = {"Type": "Task", "Resource": "arn:aws:states:::lambda:invoke",
              "OutputPath": "$.Payload",
              "Parameters": {"FunctionName": arn, "Payload.$": "$"}}
        if retry:
            st["Retry"] = [dict(r) for r in _LAMBDA_RETRY]
        if nxt:
            st["Next"] = nxt
        else:
            st["End"] = True
        return st

    return {
        "StartAt": "SubmitJob",
        "TimeoutSeconds": timeout_seconds,
        "States": {
            "SubmitJob": task(submit_arn, "Wait30Seconds"),
            "Wait30Seconds": {"Type": "Wait", "Seconds": wait_seconds, "Next": "CheckStatus"},
            "CheckStatus": task(check_arn, "JobComplete"),
            "JobComplete": {"Type": "Choice", "Choices": [
                {"Variable": "$.status", "StringEquals": "FAILED", "Next": "JobFailed"},
                {"Variable": "$.status", "StringEquals": "SUCCEEDED", "Next": "GetFinalJobStatus"},
            ], "Default": "Wait30Seconds"},
            "JobFailed": {"Type": "Fail", "Error": "DescribeJob returned FAILED",
                          "Cause": "AWS Batch Job Failed"},
            "GetFinalJobStatus": task(check_arn),
        },
    }


def _zip_bytes(code: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", code)
    return buf.getvalue()


def _create_role(ctx, principal, statements):
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    policy_name = f"{role_name}-policy"
    iam.put_role_policy(
        RoleName=role_name, PolicyName=policy_name,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name))
    return iam.get_role(RoleName=role_name)["Role"]["Arn"]


def _create_lambda_function(ctx, code, role_arn, *, handler="index.main", timeout=30):
    """Create a function, retrying the documented "role cannot be assumed by Lambda" race."""
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-poller-fn-")
    zip_bytes = _zip_bytes(code)
    resp = None
    last_err = None
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else min(120.0, left))
    while time.monotonic() < deadline:
        try:
            resp = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler=handler,
                Code={"ZipFile": zip_bytes}, Timeout=timeout, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidParameterValueException":
                last_err = exc
                time.sleep(2)
                continue
            raise
    if resp is None:
        raise AssertionError(f"create_function never became possible: {last_err!r}")
    # DeleteFunction leaves /aws/lambda/<fn> behind, so the log group outlives the function;
    # one callable deletes both so the pair cannot come apart.
    ctx.on_cleanup(lambda: _delete_function_and_log_group(ctx, name))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150},
    )
    return resp["FunctionArn"]


def _create_state_machine(ctx, definition, role_arn):
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-poller-")
    arn = sfn.create_state_machine(
        name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
        tags=[{"key": "sim2real", "value": CHECK}],
    )["stateMachineArn"]
    ctx.on_cleanup(lambda: sfn.delete_state_machine(stateMachineArn=arn))
    return arn


def _start_execution(ctx, sm_arn, payload):
    sfn = ctx.client("stepfunctions")
    return sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("sim2real-exec-"), input=json.dumps(payload),
    )["executionArn"]


def _wait_execution_terminal(ctx, exec_arn, *, timeout_s=180.0, poll_s=2.0):
    sfn = ctx.client("stepfunctions")
    deadline = time.monotonic() + timeout_s
    desc = sfn.describe_execution(executionArn=exec_arn)
    while desc["status"] == "RUNNING" and time.monotonic() < deadline:
        time.sleep(poll_s)
        desc = sfn.describe_execution(executionArn=exec_arn)
    assert desc["status"] != "RUNNING", f"execution {exec_arn} still RUNNING after {timeout_s}s"
    return desc


def _is_assume_role_race(desc) -> bool:
    """True for the create-time window in which states.amazonaws.com cannot yet assume the role."""
    return (
        desc["status"] == "FAILED"
        and desc.get("error") == "States.TaskFailed"
        and "not authorized to assume the provided role" in (desc.get("cause") or "")
    )


def _execute_past_assume_race(ctx, sm_arn, payload, *, rounds=10, timeout_s=180.0):
    """Start executions until one terminates for a reason that is NOT the assume-role race.

    Returns (executionArn, describeExecution); retained because when the race DOES reproduce the
    transient failure is indistinguishable by status from a genuinely broken poller.
    """
    last = None
    for _ in range(rounds):
        exec_arn = _start_execution(ctx, sm_arn, payload)
        last = _wait_execution_terminal(ctx, exec_arn, timeout_s=timeout_s)
        if not _is_assume_role_race(last):
            return exec_arn, last
        time.sleep(3)
    raise AssertionError(
        f"every one of {rounds} executions failed on the create-time assume-role race; the last "
        f"cause was {(last or {}).get('cause')!r}"
    )


def _history_events(ctx, exec_arn):
    """The whole execution history, paginated -- a single page is not the answer."""
    sfn = ctx.client("stepfunctions")
    assert sfn.can_paginate("get_execution_history"), "get_execution_history has no paginator"
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
        events.extend(page["events"])
    return events


def _state_entry_counts(ctx, exec_arn) -> dict[str, int]:
    counts: dict[str, int] = {}
    for event in _history_events(ctx, exec_arn):
        details = event.get("stateEnteredEventDetails")
        if details:
            counts[details["name"]] = counts.get(details["name"], 0) + 1
    return counts


def _state_exit_counts(ctx, exec_arn) -> dict[str, int]:
    counts: dict[str, int] = {}
    for event in _history_events(ctx, exec_arn):
        details = event.get("stateExitedEventDetails")
        if details:
            counts[details["name"]] = counts.get(details["name"], 0) + 1
    return counts


def _list_all_executions(ctx, sm_arn):
    """Every execution, paginated: the account is shared and page one is not the answer."""
    sfn = ctx.client("stepfunctions")
    assert sfn.can_paginate("list_executions"), "list_executions has no paginator"
    out = []
    for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=sm_arn):
        out.extend(page["executions"])
    return out

def _error_code_and_message(fn) -> tuple[str, str]:
    """The AWS error code and message fn() raises; a success fails the check."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")

def _delete_function_and_log_group(ctx, name: str) -> None:
    """Delete the function AND the log group delete_function leaves behind.

    A log stream buffered by an invocation that already returned can flush after the delete and
    recreate the group, so this re-deletes over a short bounded window rather than once.
    """
    from botocore.exceptions import ClientError

    try:
        ctx.client("lambda").delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    logs = ctx.client("logs")
    group = f"/aws/lambda/{name}"
    # ResourceNotFoundException is NOT an exit condition: at cleanup time the group often does not
    # exist YET, because a stream buffered by an invocation that already returned flushes afterwards
    # and CREATES it. So poll to the end of the window and only stop once the group has been absent
    # for two consecutive rounds.
    absent_rounds = 0
    for _ in range(8):
        try:
            logs.delete_log_group(logGroupName=group)
            absent_rounds = 0
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                absent_rounds += 1
                if absent_rounds >= 2:
                    return
            else:
                raise
        time.sleep(3)
    assert not _log_group_exists(ctx, group), f"log group {group} kept reappearing and was not reaped"


def _log_group_exists(ctx, group: str) -> bool:
    """Paginated and matched EXACTLY: the prefix filter narrows the page without bounding it, and a
    prefix match would also see an unrelated longer group name."""
    logs = ctx.client("logs")
    assert logs.can_paginate("describe_log_groups"), "describe_log_groups has no paginator"
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=group):
        for found in page.get("logGroups") or []:
            if found["logGroupName"] == group:
                return True
    return False


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
