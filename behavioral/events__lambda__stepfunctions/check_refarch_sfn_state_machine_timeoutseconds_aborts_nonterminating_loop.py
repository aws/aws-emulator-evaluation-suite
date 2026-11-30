"""refarch-sfn-state-machine-timeoutseconds-aborts-nonterminating-loop."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sfn-state-machine-timeoutseconds-aborts-nonterminating-loop"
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


# timing:real-time — workflow: 45 s https://docs.aws.amazon.com/step-functions/latest/dg/statemachine-structure.html
@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A poller whose status never becomes terminal spins on the Choice's Default branch until the
    machine-level TimeoutSeconds aborts it as TIMED_OUT -- with NO error and NO cause set, unlike a
    task-level timeout, which raises States.Timeout.
    """
    submit_src = (
        'def main(event, context):\n'
        '    return {"id": event["id"], "status": "RUNNING"}\n'
    )
    # Neither SUCCEEDED nor FAILED, forever: the Choice can only ever take its Default branch.
    check_src = (
        'def main(event, context):\n'
        '    return {"id": event["id"], "status": "RUNNING"}\n'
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

    submit_arn = _create_lambda_function(ctx, submit_src, lambda_role)
    check_arn = _create_lambda_function(ctx, check_src, lambda_role)
    sm_arn = _create_state_machine(
        ctx, _poller_definition(submit_arn, check_arn, wait_seconds=2, timeout_seconds=45), sfn_role,
    )

    # The assume-role race also terminates non-SUCCEEDED, and would do so in well under 45s -- which
    # would make this check pass in a second while grading nothing about the timeout.
    exec_arn, desc = _execute_past_assume_race(ctx, sm_arn, {"id": "sim2real-job-spin"})

    assert desc["status"] == "TIMED_OUT", (
        f"a loop that never reaches a terminal status must be aborted by the machine-level "
        f"TimeoutSeconds as TIMED_OUT; got {desc['status']!r} error={desc.get('error')!r} "
        f"cause={(desc.get('cause') or '')[:200]!r}"
    )
    # The omissions, which are the sharp half of this check.
    assert "error" not in desc, (
        f"a machine-level timeout sets NO error on the execution -- unlike a task-level timeout, "
        f"which raises States.Timeout. DescribeExecution returned error={desc.get('error')!r}"
    )
    assert "cause" not in desc, (
        f"a machine-level timeout sets NO cause; DescribeExecution returned "
        f"cause={desc.get('cause')!r}"
    )
    assert "output" not in desc, (
        f"a TIMED_OUT execution produces no output; got {desc.get('output')!r}"
    )

    counts = _state_entry_counts(ctx, exec_arn)
    # It timed out BECAUSE it looped: many laps, not one long call. An emulator that timed out on a
    # single hung state would pass the status assertion and fail this one.
    assert counts["Wait30Seconds"] >= 4, (
        f"the timeout must be reached by repeatedly traversing the back edge, not by one slow state; "
        f"the history entered Wait30Seconds only {counts['Wait30Seconds']} times"
    )
    assert counts["JobComplete"] >= 4, (
        f"the Choice should have been evaluated once per lap; got {counts['JobComplete']}"
    )
    # Every lap took the Default branch, so neither named branch was ever entered.
    assert "GetFinalJobStatus" not in counts and "JobFailed" not in counts, (
        f"a status of RUNNING matches neither named branch, so neither target may be entered; the "
        f"history entered GetFinalJobStatus={counts.get('GetFinalJobStatus')!r} and "
        f"JobFailed={counts.get('JobFailed')!r}"
    )
    # The lap count is bounded by the interval, which is what shows the Wait was honoured rather than
    # skipped: 45s of budget at a 2s wait plus two Lambda invocations cannot fit 45 laps.
    assert counts["Wait30Seconds"] <= 45, (
        f"a 2s Wait honoured for 45s cannot produce more than 45 laps; the history entered "
        f"Wait30Seconds {counts['Wait30Seconds']} times, which means the Wait was not honoured"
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
    iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust))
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

    Returns (executionArn, describeExecution). Measured on this account: the race did not reproduce
    and round 1 succeeded in 4.1s; it is retained because when it DOES reproduce the transient
    failure is indistinguishable by status from a genuinely broken poller.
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

def _delete_function_and_log_group(ctx, name: str) -> None:
    """Delete the function AND the log group delete_function leaves behind.

    A log stream buffered by an invocation that already returned can flush after the delete and
    recreate the group, so this re-deletes over a short bounded window rather than once, and raises
    if the group is never reaped.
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
