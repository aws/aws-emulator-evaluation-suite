"""refarch-sfn-poller-loop-pairs-entry-with-exit-on-every-revisit."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sfn-poller-loop-pairs-entry-with-exit-on-every-revisit"
GROUP = "job-poller-execution"
SERVICES = ["stepfunctions", "lambda"]

# SubmitJob starts the job RUNNING; CheckStatus threads a poll counter through its own output and
# answers RUNNING for the first two polls, SUCCEEDED on the third -- so the Choice's Default branch
# actually has to loop back to Wait before the execution can terminate.
_SUBMIT_SRC = 'def main(event, context):\n    return {"id": event["id"], "status": "RUNNING", "poll": 0}\n'
_CHECK_SRC = (
    'def main(event, context):\n'
    '    n = event["poll"] + 1\n'
    '    status = "SUCCEEDED" if n >= 3 else "RUNNING"\n'
    '    return {"status": status, "id": event["id"], "poll": n}\n'
)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """Two non-terminal CheckStatus polls force the Choice's Default branch to re-enter Wait and
    CheckStatus the same number of times before GetFinalJobStatus reports SUCCEEDED once. Each
    revisited state's own entry pairs with its own exit, in the loop's order, not just in aggregate.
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
        ctx, _poller_definition(submit_arn, check_arn, wait_seconds=3, timeout_seconds=300), sfn_role,
    )

    # The barrier is mandatory rather than an optimisation here: create_state_machine returns success
    # before states.amazonaws.com can assume the role, and for a short window the first executions
    # terminate FAILED with a States.TaskFailed assume-role cause. A poller whose Choice is broken
    # ALSO reports a non-SUCCEEDED terminal status, so with no barrier this check could record a green
    # oracle over the wrong failure.
    exec_arn, desc = _execute_past_assume_race(ctx, sm_arn, {"id": "sim2real-job-1"})

    assert desc["status"] == "SUCCEEDED", (
        f"the poller should reach GetFinalJobStatus and succeed; got status {desc['status']!r} "
        f"error={desc.get('error')!r} cause={(desc.get('cause') or '')[:200]!r}"
    )

    counts = _state_entry_counts(ctx, exec_arn)
    # Cardinality before content: an empty history must not read as a pass.
    assert set(counts) == {"SubmitJob", "Wait30Seconds", "CheckStatus", "JobComplete",
                           "GetFinalJobStatus"}, (
        f"the execution should enter exactly the five non-Fail states; the history reports "
        f"{sorted(counts)!r}"
    )

    # Wait always precedes CheckStatus in the definition -- on the first poll as much as on a
    # loop-back -- so the two states must be entered the same number of times. This holds regardless
    # of how many times the Choice loops, which the hard-coded count below does not.
    assert counts["Wait30Seconds"] == counts["CheckStatus"], (
        f"the Choice's Default branch must re-enter Wait once for every non-terminal CheckStatus "
        f"poll; the history entered Wait {counts['Wait30Seconds']} times against "
        f"{counts['CheckStatus']} CheckStatus entries"
    )
    # Two RUNNING polls force a third, terminal one: the loop must iterate exactly twice before
    # the Choice takes its SUCCEEDED branch.
    assert counts["CheckStatus"] == 3, (
        f"two RUNNING polls should force a third, terminal CheckStatus entry; CheckStatus was "
        f"entered {counts['CheckStatus']} times"
    )
    assert counts["JobComplete"] == counts["CheckStatus"], (
        f"the Choice should be evaluated once per CheckStatus entry; it was entered "
        f"{counts['JobComplete']} times against {counts['CheckStatus']} CheckStatus entries"
    )
    assert counts["SubmitJob"] == 1, f"SubmitJob ran {counts['SubmitJob']} times, expected 1"
    assert counts["GetFinalJobStatus"] == 1, (
        f"GetFinalJobStatus should run exactly once after SUCCEEDED; the history entered it "
        f"{counts['GetFinalJobStatus']} times"
    )

    # CheckStatus is invoked by both the CheckStatus state and the final GetFinalJobStatus state, so
    # the function's total invocation count is one more than the number of times the CheckStatus
    # STATE was entered.
    checkstatus_runs = counts["CheckStatus"] + counts["GetFinalJobStatus"]
    assert checkstatus_runs == 4, (
        f"the CheckStatus function should run once per CheckStatus-state entry plus once more for "
        f"GetFinalJobStatus; the history implies CheckStatus={counts['CheckStatus']} and "
        f"GetFinalJobStatus={counts['GetFinalJobStatus']}"
    )

    # The FAILED branch is not merely untaken but absent from the history -- effect absent.
    assert "JobFailed" not in counts, (
        "the terminal Fail state must never be entered on a SUCCEEDED status; the history entered "
        f"JobFailed {counts.get('JobFailed')!r} times"
    )

    # The output is the final CheckStatus payload, with the poll counter at its terminal value and
    # the job id threaded through every handler invocation unchanged.
    output = json.loads(desc["output"])
    assert output == {"status": "SUCCEEDED", "id": "sim2real-job-1", "poll": 4}, (
        f"the execution output should be the final CheckStatus payload with the input id threaded "
        f"through every invocation and the poll counter at its terminal value; got {output!r}"
    )

    # Exit events pair with entry events for every state: an interpreter that entered a state and
    # never left it would satisfy the counts above while leaving the execution structurally broken.
    exits = _state_exit_counts(ctx, exec_arn)
    assert exits == counts, (
        f"every entered state must also be exited on a SUCCEEDED execution; entries were {counts!r} "
        f"and exits were {exits!r}"
    )

    # The aggregate counts above cannot tell a correctly-paired history from one that balances only
    # in total -- three Wait entries and three Wait exits also describe a broken interpreter that
    # records all three entries up front and all three exits at the end. This machine has no
    # Parallel or Map branch, so at most one state is ever open; walk the ordered history and assert
    # each entry is closed by its own exit, by name, before the next state is entered.
    open_state = None
    for event in _history_events(ctx, exec_arn):
        entered = event.get("stateEnteredEventDetails")
        exited = event.get("stateExitedEventDetails")
        if entered:
            assert open_state is None, (
                f"state {entered['name']!r} entered at event {event['id']} while "
                f"{open_state!r} was still open; this execution has no concurrent branch"
            )
            open_state = entered["name"]
        elif exited:
            assert open_state == exited["name"], (
                f"state {exited['name']!r} exited at event {event['id']} while the open state was "
                f"{open_state!r}; every exit must pair with its own entry in the order the loop "
                f"produced them"
            )
            open_state = None
    assert open_state is None, f"state {open_state!r} was entered but never exited"


# ===== helpers (self-contained) =====
_LAMBDA_RETRY = [{
    "ErrorEquals": ["Lambda.ClientExecutionTimeoutException", "Lambda.ServiceException",
                    "Lambda.AWSLambdaException", "Lambda.SdkClientException",
                    "Lambda.TooManyRequestsException"],
    "IntervalSeconds": 2, "MaxAttempts": 3, "BackoffRate": 2,
}]


def _poller_definition(submit_arn, check_arn, *, wait_seconds, timeout_seconds, retry=True):
    """The job-poller ASL: submit -> wait -> check -> choice, Default looping back to wait.

    `retry` reproduces the Retry block aws-cdk-lib's tasks.LambdaInvoke emits by default
    (retryOnServiceExceptions).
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
    iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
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
    for _ in range(10):
        try:
            resp = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler=handler,
                Code={"ZipFile": zip_bytes}, Timeout=timeout, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidParameterValueException":
                last_err = exc
                time.sleep(5)
                continue
            raise
    if resp is None:
        raise AssertionError(f"create_function never became possible: {last_err!r}")
    # delete_function does NOT remove /aws/lambda/<fn>, so the log group outlives the function
    # and must be deleted explicitly. Registered as ONE callable so the pair cannot come apart.
    ctx.on_cleanup(lambda: _delete_function_and_log_group(ctx, name))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 60})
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
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() >= deadline:
            raise AssertionError(f"execution {exec_arn} still RUNNING after {timeout_s}s")
        time.sleep(poll_s)


def _is_assume_role_race(desc) -> bool:
    """True for the create-time window in which states.amazonaws.com cannot yet assume the role."""
    return (
        desc["status"] == "FAILED"
        and desc.get("error") == "States.TaskFailed"
        and "not authorized to assume the provided role" in (desc.get("cause") or "")
    )


def _execute_past_assume_race(ctx, sm_arn, payload, *, rounds=10, timeout_s=180.0):
    """Start executions until one terminates for a reason that is NOT the assume-role race.

    Returns (executionArn, describeExecution). The retry is kept even when the race does not
    reproduce, because when it DOES, the transient failure is indistinguishable by status from a
    genuinely broken poller.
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
    recreate the group, so this re-deletes over a short bounded window rather than once.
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
