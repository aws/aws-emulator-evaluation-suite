"""refarch-sfn-eventbridge-envelope-id-becomes-the-job-id."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sfn-eventbridge-envelope-id-becomes-the-job-id"
GROUP = "job-poller-eventing"
SERVICES = ["events", "stepfunctions", "lambda"]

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


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:e2e", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A rule target with no Input hands the state machine EventBridge's full envelope, so the job
    id the poller derives from `event["id"]` is the PutEvents event id, not the `id` in the detail.
    """
    sfn = ctx.client("stepfunctions")
    account = ctx.client("sts").get_caller_identity()["Account"]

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
    # Clear the create-time assume-role race directly, so a delivered event that fails on it cannot
    # be mistaken for an event that never arrived.
    _execute_past_assume_race(ctx, sm_arn, {"id": "sim2real-barrier"})

    # A pattern on a unique source stands in for a cron schedule so the envelope arrives in seconds.
    source = ctx.unique_name("sim2real.poller.")
    detail_type = "sim2real-job-submitted"
    # The detail carries an `id` of its OWN, deliberately different from any envelope id. If the
    # execution input were the detail rather than the envelope, SubmitJob would echo THIS value.
    detail_id = "sim2real-detail-id-not-the-envelope-id"
    _route_rule_to_machine(ctx, sm_arn, source)

    before = _execution_names(ctx, sm_arn)
    published = []
    arming_s = _capped(ctx, _ARMING_DEADLINE_S)
    deadline = time.monotonic() + arming_s
    new_names = set()
    next_publish = 0.0
    while time.monotonic() < deadline and not new_names:
        # Re-publish every 6 s until the rule is armed; check for a started execution every 2 s.
        if time.monotonic() >= next_publish:
            published.append(_publish(ctx, source, detail_type, {"id": detail_id, "job": "nightly"}))
            next_publish = time.monotonic() + 6
        time.sleep(2)
        # Exit on ANY new execution, never on a name this check predicted: a poll that waits for the
        # name it expects cannot fail.
        new_names = _execution_names(ctx, sm_arn) - before
    assert new_names, (
        f"no execution appeared within {arming_s:.0f}s after {len(published)} published "
        f"events on source {source!r}; the rule never delivered to the state machine"
    )
    assert len(new_names) <= len(published), (
        f"EventBridge must not start more executions than events were published; {len(published)} "
        f"events produced {len(new_names)} executions: {sorted(new_names)!r}"
    )

    exec_arn = next(
        e["executionArn"] for e in _list_all_executions(ctx, sm_arn) if e["name"] in new_names
    )
    started = sfn.describe_execution(executionArn=exec_arn)

    envelope = json.loads(started["input"])
    # The envelope's own members, none of which the publisher supplied.
    for member in ("version", "id", "detail-type", "source", "account", "time", "region",
                   "resources", "detail"):
        assert member in envelope, (
            f"the execution input must be EventBridge's envelope, which carries {member!r}; the "
            f"input was {started['input'][:400]!r}"
        )
    assert envelope["source"] == source, (
        f"the envelope's source should be the publisher's; got {envelope['source']!r}"
    )
    assert envelope["detail-type"] == detail_type, (
        f"the envelope's detail-type should be the publisher's; got {envelope['detail-type']!r}"
    )
    assert envelope["account"] == account, (
        f"the envelope's account should be the caller's account; got {envelope['account']!r}"
    )
    assert envelope["region"] == ctx.region, (
        f"the envelope's region should be {ctx.region!r}; got {envelope['region']!r}"
    )
    assert envelope["detail"] == {"id": detail_id, "job": "nightly"}, (
        f"the published detail must survive inside the envelope unchanged; got "
        f"{envelope['detail']!r}"
    )
    # The envelope id is EventBridge's, so it must be one of the ids PutEvents handed back -- and it
    # must not be the id the publisher put in the detail.
    assert envelope["id"] in published, (
        f"the envelope's id should be an id PutEvents returned ({published!r}); got "
        f"{envelope['id']!r}"
    )
    assert envelope["id"] != detail_id, (
        f"the envelope id must differ from the detail's own id, or this check cannot discriminate; "
        f"both are {envelope['id']!r}"
    )

    # SubmitJob reads the top-level event["id"], so the job id is the EventBridge event id.
    final = _wait_execution_terminal(ctx, exec_arn, timeout_s=180.0)
    assert final["status"] == "SUCCEEDED", (
        f"the delivered execution should run the poller to completion; got {final['status']!r} "
        f"error={final.get('error')!r} cause={(final.get('cause') or '')[:200]!r}"
    )
    output = json.loads(final["output"])
    assert output["id"] == envelope["id"], (
        f"SubmitJob reads the TOP-LEVEL id of its input, so with no target Input the job id is the "
        f"EventBridge event id {envelope['id']!r}; the execution output carries {output['id']!r}"
    )
    assert output["id"] != detail_id, (
        f"the job id must not be the detail's id -- that would mean the target received the detail "
        f"rather than the envelope; got {output['id']!r}"
    )
    assert output["status"] == "SUCCEEDED", (
        f"the poller's terminal status should be SUCCEEDED; got {output['status']!r}"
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


def _capped(ctx, own_s: float, margin_s: float = 30.0) -> float:
    """``own_s``, capped by the run's remaining time so a wait fails with its own message."""
    left = ctx.time_left()
    return own_s if left is None else max(1.0, min(own_s, left - margin_s))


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
    deadline = time.monotonic() + _capped(ctx, 120.0)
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
    # delete_function does NOT remove /aws/lambda/<fn>; one callable keeps the pair together.
    ctx.on_cleanup(lambda: _delete_function_and_log_group(ctx, name))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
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
    rule_arn = ev.put_rule(
        Name=rule_name, EventPattern=json.dumps({"source": [source]}), State="ENABLED",
    )["RuleArn"]
    ctx.on_cleanup(lambda: _delete_rule(ctx, rule_name))
    ev.tag_resource(ResourceARN=rule_arn, Tags=[{"Key": "sim2real", "Value": CHECK}])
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


def _publish(ctx, source, detail_type, detail):
    ev = ctx.client("events")
    resp = ev.put_events(Entries=[{
        "Source": source, "DetailType": detail_type, "Detail": json.dumps(detail)}])
    assert resp["FailedEntryCount"] == 0, f"put_events rejected the entry: {resp!r}"
    return resp["Entries"][0]["EventId"]


def _list_all_executions(ctx, sm_arn):
    """Every execution, paginated."""
    sfn = ctx.client("stepfunctions")
    assert sfn.can_paginate("list_executions"), "list_executions has no paginator"
    out = []
    for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=sm_arn):
        out.extend(page["executions"])
    return out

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
