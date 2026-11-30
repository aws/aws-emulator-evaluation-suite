"""refarch-sfn-lambda-invoke-denied-rejected-as-awslambdaexception."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sfn-lambda-invoke-denied-rejected-as-awslambdaexception"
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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """The poller's default LambdaInvoke Retry block lists Lambda.AWSLambdaException as
    retryable, so a SubmitJob task whose role lacks lambda:InvokeFunction is retried to the
    block's MaxAttempts before the execution terminally FAILs with that same code.
    """
    lambda_role = _create_role(ctx, "lambda.amazonaws.com", [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": "*"}])
    # Exactly one statement differs between the two roles: the broken one can write logs but cannot
    # invoke a function.
    denied_role = _create_role(ctx, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "logs:PutLogEvents", "Resource": "*"}])
    allowed_role = _create_role(ctx, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "logs:PutLogEvents", "Resource": "*"},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": "*"}])
    # IAM role/policy propagation exposes no condition to poll, so it is absorbed at first use by
    # bounded retries rather than a fixed sleep: _create_lambda_function retries the "role cannot be
    # assumed by Lambda" InvalidParameterValueException, and _execute_past_assume_race retries the
    # states.amazonaws.com assume-role race.

    submit_arn = _create_lambda_function(ctx, _SUBMIT_SRC, lambda_role)
    check_arn = _create_lambda_function(ctx, _CHECK_SRC, lambda_role)

    # Retry stays ON here (the poller's default): the point is that the authorization failure does
    # NOT skip the Retry block just because it can never succeed, so SubmitJob is attempted
    # MaxAttempts+1 times before the execution gives up.
    broken = _create_state_machine(
        ctx,
        _poller_definition(submit_arn, check_arn, wait_seconds=2, timeout_seconds=300),
        denied_role,
    )
    working = _create_state_machine(
        ctx, _poller_definition(submit_arn, check_arn, wait_seconds=2, timeout_seconds=300),
        allowed_role,
    )

    # POSITIVE CONTROL FIRST, and through the barrier: it establishes that the estate works and that
    # the assume-role race has passed, so the denial below cannot be that race wearing the same status.
    control_exec, control = _execute_past_assume_race(ctx, working, {"id": "sim2real-job-ok"})
    assert control["status"] == "SUCCEEDED", (
        f"the positive control has lambda:InvokeFunction and must succeed; got "
        f"{control['status']!r} cause={(control.get('cause') or '')[:200]!r}"
    )
    control_counts = _state_entry_counts(ctx, control_exec)
    assert control_counts.get("GetFinalJobStatus") == 1, (
        f"the control should reach GetFinalJobStatus once; entered states {control_counts!r}"
    )

    # THE NEGATIVE.
    denied_exec = _start_execution(ctx, broken, {"id": "sim2real-job-denied"})
    denied = _wait_execution_terminal(ctx, denied_exec, timeout_s=180.0)
    assert not _is_assume_role_race(denied), (
        f"the denial must not be the create-time assume-role race; the cause was "
        f"{denied.get('cause')!r}"
    )
    assert denied["status"] == "FAILED", (
        f"an execution whose first Task cannot invoke its function must FAIL; got "
        f"{denied['status']!r}"
    )
    assert denied.get("error") == "Lambda.AWSLambdaException", (
        f"Step Functions surfaces a lambda:InvokeFunction authorization failure as "
        f"Lambda.AWSLambdaException, not as Lambda.AccessDeniedException; the execution reported "
        f"{denied.get('error')!r} with cause {(denied.get('cause') or '')[:300]!r}"
    )
    assert "is not authorized to perform: lambda:InvokeFunction" in (denied.get("cause") or ""), (
        f"the cause should name the denied action so an operator can act on it; got "
        f"{(denied.get('cause') or '')[:300]!r}"
    )

    # The Retry block exhausted its MaxAttempts before giving up, and nothing downstream of
    # SubmitJob ever ran: the authorization failure is retried like any other listed error, not
    # fast-failed, and it never lets the loop advance.
    denied_counts = _state_entry_counts(ctx, denied_exec)
    assert denied_counts == {"SubmitJob": 1}, (
        f"a retried Task is re-attempted WITHIN its one state entry, never re-entered, and no "
        f"other state should be entered; the history entered {denied_counts!r}"
    )
    denied_attempts = _task_failed_count(ctx, denied_exec, "Lambda.AWSLambdaException")
    assert denied_attempts == _LAMBDA_RETRY[0]["MaxAttempts"] + 1, (
        f"SubmitJob's Retry block (MaxAttempts={_LAMBDA_RETRY[0]['MaxAttempts']}) should be "
        f"exhausted -- one initial attempt plus MaxAttempts retries -- before the execution "
        f"gives up; the history recorded {denied_attempts} Lambda.AWSLambdaException attempt(s)"
    )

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

    Returns (executionArn, describeExecution). Retained because when the race DOES reproduce, the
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


def _task_failed_count(ctx, exec_arn, error: str) -> int:
    """How many TaskFailed events in the history carry `error`.

    A Retry block re-attempts a failing Task WITHOUT re-entering its state (no new
    stateEnteredEventDetails), so this -- not the state-entry count -- is the retry's
    independent side-channel.
    """
    count = 0
    for event in _history_events(ctx, exec_arn):
        details = event.get("taskFailedEventDetails")
        if details and details.get("error") == error:
            count += 1
    return count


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

def _delete_function_and_log_group(ctx, name: str) -> None:
    """Delete the function AND the log group delete_function leaves behind.

    A log stream buffered by an invocation that already returned can flush after the delete and
    recreate the group, so this re-deletes over a short bounded window rather than once, and raises
    if the group keeps reappearing instead of declaring the teardown clean.
    """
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
    if _log_group_exists(ctx, group):
        raise AssertionError(f"log group {group} kept reappearing and was not reaped")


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
