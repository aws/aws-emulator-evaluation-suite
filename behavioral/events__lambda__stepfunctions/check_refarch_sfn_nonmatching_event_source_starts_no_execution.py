"""refarch-sfn-nonmatching-event-source-starts-no-execution."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sfn-nonmatching-event-source-starts-no-execution"
GROUP = "job-poller-eventing"
SERVICES = ["events", "stepfunctions", "lambda"]

_TAGS = {"sim2real:managed": "true", "sim2real": CHECK}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]
_SFN_TAGLIST = [{"key": k, "value": v} for k, v in _TAGS.items()]

# A pattern rule takes an unbounded but usually short time to arm, and an event published before it
# arms is DROPPED and never redelivered -- so the poll below republishes a fresh event every round
# rather than waiting on one probe. 240s is a budget for the tail, not an expectation.
_ARMING_DEADLINE_S = 240

_SUBMIT_SRC = 'def main(event, context):\n    return {"id": event["id"], "status": "SUCCEEDED"}\n'
_CHECK_SRC = (
    'def main(event, context):\n'
    '    if event["status"] == "SUCCEEDED":\n'
    '        return {"status": "SUCCEEDED", "id": event["id"]}\n'
    '    else:\n'
    '        return {"status": "FAILED", "id": event["id"]}\n'
)


@tags("axis:negative-delivery", "cap:c3", "concern:e2e", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """Events on a source the rule's pattern does not match start no execution, while matching-source
    events start one both before them and after them; the later one's execution is the barrier.
    """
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
        ctx, _poller_definition(submit_arn, check_arn, wait_seconds=2, timeout_seconds=300), sfn_role,
    )
    matching = ctx.unique_name("sim2real.poller.")
    other = ctx.unique_name("sim2real.unrelated.")
    # The rule arms while the barrier execution runs; the barrier is listed in `before` below.
    _route_rule_to_machine(ctx, sm_arn, matching)
    _execute_past_assume_race(ctx, sm_arn, {"id": "sim2real-barrier"})

    # POSITIVE CONTROL FIRST. The absence window must not open until the rule is proven live and
    # proven to have delivered one event: EventBridge delivery is unordered, so "published earlier"
    # is not "delivered earlier", and an absence measured before arming would pass vacuously.
    before = _execution_names(ctx, sm_arn)
    published = []
    arming_s = _budget_s(ctx, _ARMING_DEADLINE_S)
    deadline = time.monotonic() + arming_s
    delivered = set()
    polls = 0
    while time.monotonic() < deadline:
        if polls % 3 == 0:  # a fresh event every 6 s: one published before arming is dropped
            published.append(_publish(ctx, matching, "sim2real-job-submitted", {"job": "control"}))
        time.sleep(2)
        polls += 1
        delivered = _execution_names(ctx, sm_arn) - before
        if delivered:
            break
    if not delivered and _budget_spent(ctx):
        raise TimeoutError("run budget ended before the positive control arrived; not graded")
    assert delivered, (
        f"the positive control never arrived: {len(published)} events on the matching source "
        f"{matching!r} produced no execution within {arming_s:.0f}s, so no absence can be "
        f"attributed to the pattern"
    )

    # THE NEGATIVE, in the now-proven-live window.
    baseline = _execution_names(ctx, sm_arn)
    unmatched = [_publish(ctx, other, "sim2real-job-submitted", {"job": "unmatched"}) for _ in range(3)]
    assert len(unmatched) == 3, f"three unmatched events should have been accepted; got {unmatched!r}"

    # The barrier: a matching event published AFTER the unmatched ones. Once its execution exists,
    # every execution started since the baseline must come from the matching source.
    barrier_s = _budget_s(ctx, _ARMING_DEADLINE_S)
    after_deadline = time.monotonic() + barrier_s
    reappeared = set()
    polls = 0
    while time.monotonic() < after_deadline:
        if polls % 3 == 0:
            _publish(ctx, matching, "sim2real-job-submitted", {"job": "control-2"})
        time.sleep(2)
        polls += 1
        reappeared = _execution_names(ctx, sm_arn) - baseline
        if reappeared:
            break
    if not reappeared and _budget_spent(ctx):
        raise TimeoutError("run budget ended before the barrier event arrived; not graded")
    assert reappeared, (
        f"the matching source must still deliver after the unmatched events, or the suppression "
        f"proves only that the rule stopped working; no new execution appeared within "
        f"{barrier_s:.0f}s"
    )
    sources = {name: _execution_source(ctx, sm_arn, name) for name in sorted(reappeared)}
    assert all(src == matching for src in sources.values()), (
        f"an event on the non-matching source {other!r} started execution(s): sources {sources!r}; "
        f"the rule's pattern matches only {matching!r}"
    )


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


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
    iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAGLIST)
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
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else min(120.0, max(0.0, left - 5)))
    while True:
        try:
            resp = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler=handler,
                Code={"ZipFile": zip_bytes}, Timeout=timeout, Tags=_TAGS,
            )
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException"
                    or time.monotonic() >= deadline):
                raise
            time.sleep(2)
    # delete_function does NOT remove /aws/lambda/<fn>; one callable keeps the pair together.
    ctx.on_cleanup(lambda: _delete_function_and_log_group(ctx, name))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return resp["FunctionArn"]


def _create_state_machine(ctx, definition, role_arn):
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-poller-")
    arn = sfn.create_state_machine(
        name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
        tags=_SFN_TAGLIST,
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
    wait_s = _budget_s(ctx, timeout_s)
    deadline = time.monotonic() + wait_s
    desc = sfn.describe_execution(executionArn=exec_arn)
    while desc["status"] == "RUNNING" and time.monotonic() < deadline:
        time.sleep(poll_s)
        desc = sfn.describe_execution(executionArn=exec_arn)
    if desc["status"] == "RUNNING" and _budget_spent(ctx):
        raise TimeoutError(f"run budget ended while execution {exec_arn} was RUNNING; not graded")
    assert desc["status"] != "RUNNING", f"execution {exec_arn} still RUNNING after {wait_s:.0f}s"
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


def _list_all_targets(ev, rule_name):
    """Every target, paginated."""
    targets = []
    token = None
    while True:
        kwargs = {"Rule": rule_name, "Limit": 100}
        if token:
            kwargs["NextToken"] = token
        resp = ev.list_targets_by_rule(**kwargs)
        targets.extend(resp.get("Targets") or [])
        token = resp.get("NextToken")
        if not token:
            return targets


def _delete_rule(ctx, rule_name):
    """A rule with targets cannot be deleted, so detach first."""
    ev = ctx.client("events")
    try:
        ids = [t["Id"] for t in _list_all_targets(ev, rule_name)]
        if ids:
            ev.remove_targets(Rule=rule_name, Ids=ids)
        ev.delete_rule(Name=rule_name)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("ResourceNotFoundException",):
            raise RuntimeError(f"could not delete events rule {rule_name}: {exc}") from exc


def _route_rule_to_machine(ctx, sm_arn, source):
    """A pattern rule on the default bus that forwards `source` to the machine with NO Input."""
    ev = ctx.client("events")
    role_arn = _create_role(ctx, "events.amazonaws.com", [
        {"Effect": "Allow", "Action": "states:StartExecution", "Resource": sm_arn}])
    rule_name = ctx.unique_name("sim2real-pollerrule-")
    ev.put_rule(
        Name=rule_name, EventPattern=json.dumps({"source": [source]}), State="ENABLED",
        Tags=_TAGLIST,
    )
    ctx.on_cleanup(lambda: _delete_rule(ctx, rule_name))
    # No Input member: the target receives EventBridge's own envelope, which is the whole subject.
    resp = ev.put_targets(Rule=rule_name, Targets=[
        {"Id": "Target0", "Arn": sm_arn, "RoleArn": role_arn}])
    assert resp["FailedEntryCount"] == 0, f"put_targets rejected the target: {resp!r}"
    return rule_name


def _execution_names(ctx, sm_arn) -> set:
    sfn = ctx.client("stepfunctions")
    assert sfn.can_paginate("list_executions"), "list_executions has no paginator"
    names = set()
    for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=sm_arn):
        names.update(e["name"] for e in page["executions"])
    return names


def _execution_source(ctx, sm_arn, name):
    """The `source` of the EventBridge envelope an execution was started with."""
    arn = sm_arn.replace(":stateMachine:", ":execution:") + ":" + name
    desc = ctx.client("stepfunctions").describe_execution(executionArn=arn)
    return json.loads(desc["input"]).get("source")


def _publish(ctx, source, detail_type, detail):
    ev = ctx.client("events")
    resp = ev.put_events(Entries=[{
        "Source": source, "DetailType": detail_type, "Detail": json.dumps(detail)}])
    assert resp["FailedEntryCount"] == 0, f"put_events rejected the entry: {resp!r}"
    return resp["Entries"][0]["EventId"]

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
