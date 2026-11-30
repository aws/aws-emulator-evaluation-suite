"""refarch-sfn-stop-execution-on-terminal-execution-is-idempotent."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sfn-stop-execution-on-terminal-execution-is-idempotent"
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """StopExecution on an already SUCCEEDED execution returns 200 and changes nothing: status,
    output and stopDate are unchanged, no history event or abort is added, and a second stop is too.
    """
    sfn = ctx.client("stepfunctions")

    lambda_role = _create_role(ctx, "lambda.amazonaws.com", [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": "*"}])
    sfn_role = _create_role(ctx, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": "*"}])
    # IAM propagation exposes no condition to poll, so it is absorbed by bounded retries at first
    # use (_create_lambda_function, _execute_past_assume_race).

    submit_arn = _create_lambda_function(ctx, _SUBMIT_SRC, lambda_role)
    check_arn = _create_lambda_function(ctx, _CHECK_SRC, lambda_role)
    sm_arn = _create_state_machine(
        ctx, _poller_definition(submit_arn, check_arn, wait_seconds=3, timeout_seconds=300), sfn_role,
    )

    exec_arn, before = _execute_past_assume_race(ctx, sm_arn, {"id": "sim2real-job-stop"})
    assert before["status"] == "SUCCEEDED", (
        f"the execution must reach SUCCEEDED before it is stopped; got {before['status']!r} "
        f"cause={(before.get('cause') or '')[:200]!r}"
    )
    before_output = before["output"]
    before_stop_date = before["stopDate"]
    before_events = len(_history_events(ctx, exec_arn))

    resp = sfn.stop_execution(executionArn=exec_arn)
    assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"stopping a terminal execution is accepted, not rejected; got "
        f"{resp['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert "stopDate" in resp, f"StopExecution always returns a stopDate; got keys {sorted(resp)!r}"

    after = sfn.describe_execution(executionArn=exec_arn)
    assert after["status"] == "SUCCEEDED", (
        f"a terminal execution must NOT be flipped to ABORTED by a stop; the status is now "
        f"{after['status']!r}"
    )
    assert after["output"] == before_output, (
        f"the output must survive the no-op stop; it was {before_output!r} and is now "
        f"{after.get('output')!r}"
    )
    assert after["stopDate"] == before_stop_date, (
        f"the execution's own stopDate is the moment it succeeded and must not be rewritten by the "
        f"stop; it was {before_stop_date!r} and is now {after['stopDate']!r}"
    )
    assert "error" not in after and "cause" not in after, (
        f"the no-op stop must not attach a failure reason; got error={after.get('error')!r} "
        f"cause={after.get('cause')!r}"
    )

    # The history is the strongest effect-absent assertion available: no new event was recorded.
    events = _history_events(ctx, exec_arn)
    assert len(events) == before_events, (
        f"the no-op stop must append no history event; the history had {before_events} events and "
        f"now has {len(events)}"
    )
    aborted = [e["type"] for e in events if "Abort" in e["type"]]
    assert aborted == [], f"no abort event may appear in the history; got {aborted!r}"

    # Idempotent under repetition, which is the property a defensive cleanup loop depends on.
    sfn.stop_execution(executionArn=exec_arn)
    twice = sfn.describe_execution(executionArn=exec_arn)
    assert twice["status"] == "SUCCEEDED", (
        f"a second stop must still be a no-op; the status is now {twice['status']!r}"
    )

_LAMBDA_RETRY = [{
    "ErrorEquals": ["Lambda.ClientExecutionTimeoutException", "Lambda.ServiceException",
                    "Lambda.AWSLambdaException", "Lambda.SdkClientException",
                    "Lambda.TooManyRequestsException"],
    "IntervalSeconds": 2, "MaxAttempts": 3, "BackoffRate": 2,
}]


def _poller_definition(submit_arn, check_arn, *, wait_seconds, timeout_seconds, retry=True):
    """Job-poller ASL: submit -> wait -> check -> choice, Default looping back to wait.

    `retry` adds the Retry block CDK's tasks.LambdaInvoke emits by default.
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
    deadline = time.monotonic() + (120.0 if left is None else max(1.0, min(120.0, left - 5.0)))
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
    # delete_function does NOT remove /aws/lambda/<fn>; one callable keeps the pair together.
    ctx.on_cleanup(lambda: _delete_function_and_log_group(ctx, name))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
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

    Returns (executionArn, describeExecution).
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
    """Delete the function AND the log group delete_function leaves behind, re-deleting over a
    bounded window because a late-flushed stream can recreate the group."""
    from botocore.exceptions import ClientError

    try:
        ctx.client("lambda").delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise RuntimeError(f"could not delete function {name}: {exc}") from exc
    logs = ctx.client("logs")
    group = f"/aws/lambda/{name}"
    # A single ResourceNotFoundException is not an exit: the group may not exist YET, since a late
    # buffered flush creates it. Stop only after two consecutive absent rounds.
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
                raise RuntimeError(f"could not delete log group {group}: {exc}") from exc
        time.sleep(3)
    if _log_group_exists(ctx, group):
        raise RuntimeError(f"log group {group} kept reappearing and was not reaped")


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
