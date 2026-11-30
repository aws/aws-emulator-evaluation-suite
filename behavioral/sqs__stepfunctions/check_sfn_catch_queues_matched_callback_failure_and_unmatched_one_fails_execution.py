"""sfn-catch-queues-matched-callback-failure-and-unmatched-one-fails-execution."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sfn-catch-queues-matched-callback-failure-and-unmatched-one-fails-execution"

GROUP = "error-propagation"

SERVICES = ["sqs", "stepfunctions"]

CAUGHT_ERROR = "Order.Rejected"
UNCAUGHT_ERROR = "Order.Unpriced"
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_DENIED_MARKERS = ("AccessDenied", "not authorized")
_PARTITION_REGION_ACCOUNT = r"arn:aws[a-z-]*:{svc}:[a-z0-9-]+:\d{{12}}:"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _budget_s(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """A wait bounded by cap_s and by the runner's remaining time less reserve_s, at least 1 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - reserve_s))


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` if it is a string fully matching ``pattern``; otherwise fail naming ``what``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} {value!r} does not match {pattern!r}"
    )
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, stem: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
    _shaped(url, rf"https?://\S+/\d{{12}}/{re.escape(name)}", "CreateQueue QueueUrl")
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    _shaped(arn, _PARTITION_REGION_ACCOUNT.format(svc="sqs") + re.escape(name), "QueueArn")
    return url, arn


def _role(ctx, iam, queue_arns: list[str]) -> str:
    name = ctx.unique_name("sim2real-xsvc-sfn-catch-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    _shaped(arn, rf"arn:aws[a-z-]*:iam::\d{{12}}:role/{re.escape(name)}", "CreateRole Arn")
    send_only = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arns}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps(send_only))
    ctx.on_cleanup(
        _teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="send"), "NoSuchEntity"
        )
    )
    return arn


def _definition(work_url: str, catch_url: str) -> str:
    """A callback task whose single catcher forwards one named error, with the input, to a queue."""
    return json.dumps(
        {
            "StartAt": "Dispatch",
            "States": {
                "Dispatch": {
                    "Type": "Task",
                    "Resource": "arn:aws:states:::sqs:sendMessage.waitForTaskToken",
                    "Parameters": {
                        "QueueUrl": work_url,
                        "MessageBody": {"order.$": "$.order", "token.$": "$$.Task.Token"},
                    },
                    "TimeoutSeconds": 300,
                    "Catch": [
                        {"ErrorEquals": [CAUGHT_ERROR], "ResultPath": "$.failure", "Next": "Report"}
                    ],
                    "Next": "Shipped",
                },
                "Report": {
                    "Type": "Task",
                    "Resource": "arn:aws:states:::sqs:sendMessage",
                    "Parameters": {
                        "QueueUrl": catch_url,
                        "MessageBody": {
                            "order.$": "$.order",
                            "error.$": "$.failure.Error",
                            "cause.$": "$.failure.Cause",
                        },
                    },
                    "ResultSelector": {"MessageId.$": "$.MessageId"},
                    "End": True,
                },
                "Shipped": {"Type": "Succeed"},
            },
        }
    )


def _create_state_machine(ctx, sfn, role_arn: str, definition: str) -> str:
    """Create the state machine, retrying only while the new role's trust is not yet assumable."""
    name = ctx.unique_name("sim2real-xsvc-catch-sm-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=definition,
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
            continue
        ctx.on_cleanup(
            _teardown(lambda a=arn: _delete_state_machine(sfn, a), "StateMachineDoesNotExist")
        )
        pattern = _PARTITION_REGION_ACCOUNT.format(svc="states") + "stateMachine:" + re.escape(name)
        return _shaped(arn, pattern, "CreateStateMachine stateMachineArn")
    raise AssertionError("unreachable")


def _delete_state_machine(sfn, arn: str) -> None:
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 330
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("state machine still present 330 s after its delete")
        time.sleep(2)


def _stop_if_running(sfn, arn: str) -> None:
    """Stop the execution if it still runs, then wait until it reports a terminal status."""
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)
    deadline = time.monotonic() + 20
    while sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING 20 s after StopExecution")
        time.sleep(1)


def _start(ctx, sfn, sm_arn: str, order: str) -> str:
    arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps({"order": order}))[
        "executionArn"
    ]
    ctx.on_cleanup(lambda a=arn: _stop_if_running(sfn, a))
    pattern = _PARTITION_REGION_ACCOUNT.format(svc="states") + r"execution:[^:\s]+:[^:\s]+"
    return _shaped(arn, pattern, "StartExecution executionArn")


def _await_token(ctx, sfn, sqs, work_url: str, exec_arn: str, order: str):
    """The task token the execution queued for ``order``, or the execution's failure if it ended."""
    deadline = time.monotonic() + _budget_s(ctx, 120.0, 60)
    while time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=work_url, MaxNumberOfMessages=1, WaitTimeSeconds=2)
        for msg in got.get("Messages", []):
            body = json.loads(msg["Body"])
            sqs.delete_message(QueueUrl=work_url, ReceiptHandle=msg["ReceiptHandle"])
            assert body["order"] == order, (
                f"the work queue held a message for order {body['order']!r}, expected {order!r}"
            )
            return _shaped(body.get("token"), r"\S+", "queued task token"), None
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return None, desc
    raise AssertionError(f"no task token for order {order!r} reached the work queue in time")


def _dispatch(ctx, sfn, sqs, sm_arn: str, work_url: str, order: str) -> tuple[str, str]:
    """Start an execution and return (execution ARN, its token), retrying only on role propagation."""
    for attempt in range(6):
        exec_arn = _start(ctx, sfn, sm_arn, order)
        token, ended = _await_token(ctx, sfn, sqs, work_url, exec_arn, order)
        if token is not None:
            return exec_arn, token
        reason = f"{ended.get('error')} {ended.get('cause')}"
        if attempt == 5 or not any(m in reason for m in _DENIED_MARKERS):
            raise AssertionError(
                f"execution ended {ended['status']!r} before queuing its token: {reason!r}"
            )
        time.sleep(min(2 ** (attempt + 1), 20))
    raise AssertionError("unreachable")


def _drain(sqs, url: str) -> list[dict]:
    """Receive and delete what the queue holds right now."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get(
        "Messages", []
    )
    for msg in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return msgs


def _terminal(ctx, sfn, exec_arn: str) -> dict:
    deadline = time.monotonic() + _budget_s(ctx, 120.0, 60)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING after its task token was answered")
        time.sleep(1)


@tags(
    "axis:negative-delivery",
    "cap:c3",
    "concern:data-plane",
    "concern:eventing",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A Catch naming the error a callback worker reports queues that error, its cause and the
    input; an error no catcher names fails the execution with it and queues nothing.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    work_url, work_arn = _queue(ctx, sqs, "work")
    catch_url, catch_arn = _queue(ctx, sqs, "caught")
    role_arn = _role(ctx, iam, [work_arn, catch_arn])
    sm_arn = _create_state_machine(ctx, sfn, role_arn, _definition(work_url, catch_url))

    # The caught leg: the worker fails the callback with the error the catcher names.
    order_a = ctx.unique_name("order-a-")
    cause_a = f"no stock left for {order_a}"
    exec_a, token_a = _dispatch(ctx, sfn, sqs, sm_arn, work_url, order_a)
    sfn.send_task_failure(taskToken=token_a, error=CAUGHT_ERROR, cause=cause_a)
    sent_at = time.monotonic()
    caught = {}
    deadline = sent_at + _budget_s(ctx, 120.0, 60)
    while not caught:
        # Standard queues deliver at least once: a redelivery repeats the MessageId.
        caught = {
            _shaped(m["MessageId"], _UUID.pattern, "caught MessageId"): m
            for m in _drain(sqs, catch_url)
        }
        if not caught and time.monotonic() > deadline:
            raise AssertionError("the catcher's message never reached the caught queue")
    latency = time.monotonic() - sent_at
    assert len(caught) == 1, f"expected one caught message, got {len(caught)} distinct ones"
    caught_id, caught_msg = next(iter(caught.items()))
    expected_a = {"order": order_a, "error": CAUGHT_ERROR, "cause": cause_a}
    body = json.loads(caught_msg["Body"])
    assert body == expected_a, (
        f"the caught queue carried {body!r}, not the order with the worker's error and cause"
    )
    done_a = _terminal(ctx, sfn, exec_a)
    assert done_a["status"] == "SUCCEEDED", (
        f"the caught execution ended {done_a['status']!r}: {done_a.get('error')!r}"
    )
    assert json.loads(done_a["output"]) == {"MessageId": caught_id}, (
        f"execution output {done_a['output']!r} does not name the message the queue delivered"
    )

    # The uncaught leg: same wiring, an error no catcher names.
    order_b = ctx.unique_name("order-b-")
    cause_b = f"no price list covers {order_b}"
    exec_b, token_b = _dispatch(ctx, sfn, sqs, sm_arn, work_url, order_b)
    sfn.send_task_failure(taskToken=token_b, error=UNCAUGHT_ERROR, cause=cause_b)
    done_b = _terminal(ctx, sfn, exec_b)
    assert (done_b["status"], done_b.get("error"), done_b.get("cause")) == (
        "FAILED",
        UNCAUGHT_ERROR,
        cause_b,
    ), (
        f"the uncaught execution ended {done_b['status']!r} with error {done_b.get('error')!r} "
        f"and cause {done_b.get('cause')!r}"
    )

    window = max(10.0, 3 * latency)
    stray = []
    hold_until = time.monotonic() + window
    while time.monotonic() < hold_until:
        for msg in _drain(sqs, catch_url):
            # A redelivery of the caught leg's message is not a delivery for the uncaught error.
            if msg["MessageId"] != caught_id and json.loads(msg["Body"]) != expected_a:
                stray.append(json.loads(msg["Body"]))
    assert stray == [], f"the caught queue received {stray!r} after an uncaught error"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
