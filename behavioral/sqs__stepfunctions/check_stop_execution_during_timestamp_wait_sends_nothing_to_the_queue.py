"""stop-execution-during-timestamp-wait-sends-nothing-to-the-queue."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-execution-during-timestamp-wait-sends-nothing-to-the-queue"
GROUP = "execution-lifecycle"
SERVICES = ["sqs", "stepfunctions"]

_STOPPED_AHEAD_S = 60
_TWIN_AHEAD_S = 15
_STOP_AFTER_S = 5
_HOLD_AFTER_STOP_S = 70


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, label: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-{label}-")
    url = sqs.create_queue(QueueName=name,
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sqs:{ctx.region}:{ctx.account}:{re.escape(name)}", arn), (
        f"QueueArn {arn!r} is not the ARN of a queue named {name!r}"
    )
    return url, arn


def _role(ctx, iam, queue_arns: list) -> str:
    """A role Step Functions may assume, allowed only to send to ``queue_arns``."""
    name = ctx.unique_name("sim2real-waitsend-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"role Arn {arn!r} is not the ARN of a role named {name!r}"
    )
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arns}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send"),
                             "NoSuchEntity"))
    return arn


def _send_task(queue_url: str) -> dict:
    return {"Type": "Task", "Resource": "arn:aws:states:::sqs:sendMessage",
            "Parameters": {"QueueUrl": queue_url, "MessageBody.$": "$.marker"}, "End": True}


def _machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-waitsend-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:stateMachine:{re.escape(name)}", arn
    ), f"stateMachineArn {arn!r} is not the ARN of a machine named {name!r}"
    return arn


def _stop_unless_done(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _start(ctx, sfn, sm_arn: str, payload: dict) -> dict:
    started = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload))
    arn = started["executionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_unless_done(sfn, arn), "ExecutionDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:execution:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+",
        arn), f"executionArn {arn!r} is not an execution ARN"
    return started


def _finish(sfn, arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget_s:.0f}s")
        time.sleep(2)


# Causes a just-created role gives until IAM has propagated it.
_PROPAGATION = ("not authorized to assume", "security token included in the request is invalid",
                "AccessDenied")


def _await_role_usable(ctx, sfn, probe_url: str, role_arn: str) -> None:
    """Run a one-send probe machine to its own queue until the fresh role can send."""
    probe = _machine(ctx, sfn, {"StartAt": "Send", "States": {"Send": _send_task(probe_url)}},
                     role_arn)
    for attempt in range(8):
        done = _finish(sfn, _start(ctx, sfn, probe, {"marker": "probe"})["executionArn"], 60)
        if done["status"] == "SUCCEEDED":
            return
        cause = done.get("cause") or ""
        if not any(m in cause for m in _PROPAGATION) or attempt == 7:
            raise AssertionError(f"the probe run ended {done['status']!r}: {cause!r}")
        time.sleep(min(2 ** attempt, 10))


def _receive(sqs, url: str) -> list:
    return sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
                               AttributeNames=["SentTimestamp"]).get("Messages", [])


def _depth(sqs, url: str) -> int:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages"])
    return int(attrs["Attributes"]["ApproximateNumberOfMessages"])


def _types(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [e["type"] for page in pages for e in page["events"]]


def _until_iso(seconds_ahead: int) -> str:
    when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=seconds_ahead)
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


# timing:real-time — workflow: 60 s https://docs.aws.amazon.com/step-functions/latest/dg/state-wait.html
@tags("axis:negative-delivery", "cap:c4", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """StopExecution during a TimestampPath Wait ends the run ABORTED and its sqs:sendMessage Task
    never sends, while an unstopped twin of the same machine delivers its message to the same queue.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StopExecution.html
    """
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")

    url, queue_arn = _queue(ctx, sqs, "waitstop-q")
    probe_url, probe_arn = _queue(ctx, sqs, "waitstop-probe")
    role = _role(ctx, iam, [queue_arn, probe_arn])
    _await_role_usable(ctx, sfn, probe_url, role)
    sm_arn = _machine(ctx, sfn, {"StartAt": "Hold", "States": {
        "Hold": {"Type": "Wait", "TimestampPath": "$.until", "Next": "Send"},
        "Send": _send_task(url)}}, role)

    stopped_marker = ctx.unique_name("stopped-")
    twin_marker = ctx.unique_name("twin-")
    began = time.monotonic()
    stopped = _start(ctx, sfn, sm_arn, {"marker": stopped_marker,
                                        "until": _until_iso(_STOPPED_AHEAD_S)})["executionArn"]
    twin = _start(ctx, sfn, sm_arn, {"marker": twin_marker,
                                     "until": _until_iso(_TWIN_AHEAD_S)})["executionArn"]
    time.sleep(max(0.0, began + _STOP_AFTER_S - time.monotonic()))
    sfn.stop_execution(executionArn=stopped)
    stop_at = time.monotonic()

    desc = _finish(sfn, stopped, 30)
    assert desc["status"] == "ABORTED", f"the stopped run ended {desc['status']!r}"
    kinds = _types(sfn, stopped)
    # The stopped Wait records no state-level event of its own: ExecutionAborted follows its entry.
    assert kinds[-2:] == ["WaitStateEntered", "ExecutionAborted"] and "WaitStateExited" not in kinds, (
        f"the stopped run's history must end WaitStateEntered, ExecutionAborted; types {kinds!r}"
    )

    seen: list = []
    twin_seen = False
    while time.monotonic() - stop_at < _HOLD_AFTER_STOP_S:
        for m in _receive(sqs, url):
            if m["Body"] == twin_marker:
                twin_seen = True
                sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            else:
                seen.append(m["Body"])
    assert twin_seen, "the unstopped twin's message never arrived on the same queue"
    twin_desc = _finish(sfn, twin, 30)
    assert twin_desc["status"] == "SUCCEEDED", f"the twin run ended {twin_desc['status']!r}"
    assert seen == [], f"the stopped run's send must never happen; received {seen!r}"
    depth = _depth(sqs, url)
    assert depth == 0, f"{_HOLD_AFTER_STOP_S}s after the stop the queue still holds {depth} message(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
