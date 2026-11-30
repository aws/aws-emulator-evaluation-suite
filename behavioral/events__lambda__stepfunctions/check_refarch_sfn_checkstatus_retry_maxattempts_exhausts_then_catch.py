"""refarch-sfn-checkstatus-retry-maxattempts-exhausts-then-catch."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sfn-checkstatus-retry-maxattempts-exhausts-then-catch"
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Retry of MaxAttempts=2 on the CheckStatus Task re-invokes a raising handler exactly twice
    more -- three invocations, counting retries AFTER the first attempt -- and then the Catch
    routes to the poller's Fail state rather than failing the execution with the Lambda error.
    """
    raising_src = (
        'def main(event, context):\n'
        '    raise RuntimeError("sim2real-checkstatus-unavailable")\n'
    )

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
    raising_arn = _create_lambda_function(ctx, raising_src, lambda_role)

    definition = _poller_definition(
        submit_arn, raising_arn, wait_seconds=2, timeout_seconds=300, retry=False,
    )
    definition["States"]["CheckStatus"]["Retry"] = [{
        "ErrorEquals": ["States.TaskFailed"],
        "IntervalSeconds": 1, "MaxAttempts": 2, "BackoffRate": 1.0,
    }]
    definition["States"]["CheckStatus"]["Catch"] = [{
        "ErrorEquals": ["States.ALL"], "Next": "JobFailed",
    }]
    sm_arn = _create_state_machine(ctx, definition, sfn_role)

    # The expected outcome is FAILED via the Fail state, which is also the assume-role race's status.
    exec_arn, desc = _execute_past_assume_race(ctx, sm_arn, {"id": "sim2real-job-retry"})

    assert desc["status"] == "FAILED", (
        f"the Catch routes to a Fail state, so the execution fails; got {desc['status']!r}"
    )
    # The Catch won, so the execution carries the FAIL STATE's strings -- not the Lambda's error.
    assert desc.get("error") == "DescribeJob returned FAILED", (
        f"once the Catch routes to JobFailed the execution reports that state's Error, not the "
        f"Lambda error; got {desc.get('error')!r}"
    )
    assert desc.get("cause") == "AWS Batch Job Failed", (
        f"the execution cause should be the Fail state's Cause; got {desc.get('cause')!r}"
    )

    # THE BOUNDARY: MaxAttempts=2 means two RETRIES, so three scheduled attempts in total.
    types = _event_type_counts(ctx, exec_arn)
    failed_attempts = types.get("LambdaFunctionFailed", 0) + types.get("TaskFailed", 0)
    assert failed_attempts == 3, (
        f"MaxAttempts=2 permits two retries AFTER the initial attempt, so the raising handler must "
        f"fail exactly three times; the history records {failed_attempts} failed attempts "
        f"(event type counts: {types!r})"
    )
    scheduled = types.get("LambdaFunctionScheduled", 0) + types.get("TaskScheduled", 0)
    assert scheduled == 4, (
        f"one SubmitJob attempt plus three CheckStatus attempts should be scheduled; the history "
        f"records {scheduled}"
    )

    counts = _state_entry_counts(ctx, exec_arn)
    # All three attempts happen inside ONE state entry: a retry re-invokes the task, it does not
    # re-enter the state, and an emulator that re-enters would report 3 here.
    assert counts["CheckStatus"] == 1, (
        f"the three attempts are retries WITHIN one state entry, so CheckStatus is entered once; the "
        f"history entered it {counts['CheckStatus']} times"
    )
    assert counts.get("JobFailed") == 1, (
        f"the Catch should route to JobFailed exactly once; the history entered "
        f"{counts.get('JobFailed')!r} (states: {sorted(counts)!r})"
    )
    # Effect absent: the retries never let the Choice or the success branch run.
    assert "JobComplete" not in counts and "GetFinalJobStatus" not in counts, (
        f"a caught task failure bypasses the Choice entirely; the history entered "
        f"JobComplete={counts.get('JobComplete')!r} "
        f"GetFinalJobStatus={counts.get('GetFinalJobStatus')!r}"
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
                Code={"ZipFile": zip_bytes}, Timeout=timeout,
                Tags={"sim2real": CHECK},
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


def _event_type_counts(ctx, exec_arn) -> dict[str, int]:
    counts: dict[str, int] = {}
    for event in _history_events(ctx, exec_arn):
        counts[event["type"]] = counts.get(event["type"], 0) + 1
    return counts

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
