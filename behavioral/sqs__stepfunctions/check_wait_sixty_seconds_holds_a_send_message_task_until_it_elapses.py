"""wait-sixty-seconds-holds-a-send-message-task-until-it-elapses."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "wait-sixty-seconds-holds-a-send-message-task-until-it-elapses"
GROUP = "execution-lifecycle"
SERVICES = ["sqs", "stepfunctions"]

_WAIT_S = 60
# Slack for comparing the queue's clock with the execution's start clock.
_CLOCK_SLACK_S = 1.0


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


# timing:real-time — workflow: 60 s https://docs.aws.amazon.com/step-functions/latest/dg/state-wait.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:eventing", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """A 60 s Wait ahead of an sqs:sendMessage Task keeps the queue empty while it holds; then
    the run succeeds and exactly one message arrives, sent no earlier than 60 s after the start.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/connect-sqs.html
    """
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")

    url, queue_arn = _queue(ctx, sqs, "waitsend-q")
    probe_url, probe_arn = _queue(ctx, sqs, "waitsend-probe")
    role = _role(ctx, iam, [queue_arn, probe_arn])
    _await_role_usable(ctx, sfn, probe_url, role)
    sm_arn = _machine(ctx, sfn, {"StartAt": "Hold", "States": {
        "Hold": {"Type": "Wait", "Seconds": _WAIT_S, "Next": "Send"},
        "Send": _send_task(url)}}, role)

    marker = ctx.unique_name("held-")
    began = time.monotonic()
    started = _start(ctx, sfn, sm_arn, {"marker": marker})
    exec_arn = started["executionArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:execution:[^:]+:[^:]+",
                        exec_arn), f"executionArn {exec_arn!r} has the wrong shape"
    start_epoch = started["startDate"].timestamp()

    # Read the queue through the first half of the Wait (the 5 s and 30 s marks included).
    for mark in (5, 30):
        time.sleep(max(0.0, began + mark - time.monotonic()))
        early = _receive(sqs, url)
        assert early == [] and _depth(sqs, url) == 0, (
            f"{mark}s into a {_WAIT_S}s Wait the queue must be empty; received {early!r}, "
            f"depth {_depth(sqs, url)}"
        )
        status = sfn.describe_execution(executionArn=exec_arn)["status"]
        assert status == "RUNNING", f"{mark}s into the Wait the run read {status!r}"

    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 900.0) - 60)
    got: list = []
    while not got:
        got = _receive(sqs, url)
        if not got and time.monotonic() > deadline:
            raise AssertionError(f"no message arrived after the {_WAIT_S}s Wait")
    desc = _finish(sfn, exec_arn, 60)
    assert desc["status"] == "SUCCEEDED", (
        f"the run ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    assert [m["Body"] for m in got] == [marker], (
        f"exactly the run's one message must arrive; got bodies {[m['Body'] for m in got]!r}"
    )
    sent_epoch = int(got[0]["Attributes"]["SentTimestamp"]) / 1000.0
    assert sent_epoch - start_epoch >= _WAIT_S - _CLOCK_SLACK_S, (
        f"the message was sent {sent_epoch - start_epoch:.3f}s after the start, inside the Wait"
    )
    sqs.delete_message(QueueUrl=url, ReceiptHandle=got[0]["ReceiptHandle"])
    later = _receive(sqs, url) + _receive(sqs, url)
    assert later == [], f"a second message arrived after the first was deleted: {later!r}"
    kinds = _types(sfn, exec_arn)
    assert kinds.count("TaskSucceeded") == 1 and kinds[-1] == "ExecutionSucceeded", (
        f"the run must send once and succeed; history types {kinds!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
