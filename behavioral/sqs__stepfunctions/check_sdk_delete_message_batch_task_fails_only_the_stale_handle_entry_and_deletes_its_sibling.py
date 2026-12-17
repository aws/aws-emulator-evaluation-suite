"""sdk-delete-message-batch-task-fails-only-the-stale-handle-entry-and-deletes-its-sibling."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-delete-message-batch-task-fails-only-the-stale-handle-entry-and-deletes-its-sibling"
GROUP = "sdk-integration-batch-results"
SERVICES = ["sqs", "stepfunctions"]

_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_BOGUS_HANDLE = "not-a-handle-this-queue-issued"
_HOLD_S = 20


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _drop_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until it reads DELETING or is gone.

    Every execution of an express machine here was synchronous and has ended, so a DELETING
    machine no longer uses its role.
    """
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("the state machine neither read DELETING nor went away after its delete")


def _bound(ctx, cap: float) -> float:
    """A wait of at most ``cap`` seconds that leaves the teardown room in the check's budget."""
    left = ctx.time_left()
    return cap if left is None else max(20.0, min(cap, left - 90.0))


def _run_batch(sfn, machine: str, queue_url: str, entries: list[dict]) -> dict:
    """One synchronous execution of the batch-delete task over ``entries``."""
    return sfn.start_sync_execution(
        stateMachineArn=machine, input=json.dumps({"queue": queue_url, "entries": entries}))


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Step Functions SDK DeleteMessageBatch task succeeds with the stale-handle entry listed
    under Failed, while the entry holding a live handle is deleted and an untouched message returns.
    """
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-batchdel-"), tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url), *_QUEUE_GONE))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-xsvc-batchdel-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="batch-delete", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:DeleteMessage", "Resource": queue_arn}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="batch-delete"), "NoSuchEntity"))

    definition = json.dumps({
        "StartAt": "DropBatch",
        "States": {"DropBatch": {
            "Type": "Task",
            "Resource": "arn:aws:states:::aws-sdk:sqs:deleteMessageBatch",
            "Parameters": {"QueueUrl.$": "$.queue", "Entries.$": "$.entries"},
            "End": True,
        }},
    })
    machine = None
    for attempt in range(8):
        try:
            machine = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-xsvc-batchdel-"), definition=definition,
                roleArn=role_arn, type="EXPRESS", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda m=machine: _drop_machine(sfn, m))

    # A new role becomes usable with no signal to poll; a stale-only batch waits that out.
    stale_entry = {"Id": "stale", "ReceiptHandle": _BOGUS_HANDLE}
    for attempt in range(8):
        warm = _run_batch(sfn, machine, queue_url, [stale_entry])
        if warm["status"] == "SUCCEEDED":
            break
        time.sleep(min(2 ** attempt, 15))
    assert warm["status"] == "SUCCEEDED", (
        f"the stale-only batch execution ended {warm['status']!r}: {warm.get('cause')!r}")

    drop_body = ctx.unique_name("drop-")
    keep_body = ctx.unique_name("keep-")
    for body in (drop_body, keep_body):
        sqs.send_message(QueueUrl=queue_url, MessageBody=body)
    handles: dict[str, str] = {}
    drop_hidden_until = 0.0
    deadline = time.monotonic() + _bound(ctx, 40)
    while len(handles) < 2 and time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                  WaitTimeSeconds=5, VisibilityTimeout=_HOLD_S)
        for msg in got.get("Messages", []):
            handles[msg["Body"]] = msg["ReceiptHandle"]
            if msg["Body"] == drop_body:
                # Read after the receive returned, so never earlier than the queue's own deadline.
                drop_hidden_until = time.monotonic() + _HOLD_S
    assert set(handles) == {drop_body, keep_body}, (
        f"received {len(handles)} of the 2 sent messages before the batch")

    result = _run_batch(sfn, machine, queue_url, [
        {"Id": "live", "ReceiptHandle": handles[drop_body]}, stale_entry,
    ])
    assert result["status"] == "SUCCEEDED", (
        f"one stale entry should not fail the task, the execution ended {result['status']!r}: "
        f"{result.get('cause')!r}")
    out = json.loads(result["output"])
    assert [e["Id"] for e in out.get("Successful", [])] == ["live"], (
        f"Successful entries were {out.get('Successful')!r}, expected only 'live'")
    failed = out.get("Failed", [])
    assert [e.get("Id") for e in failed] == ["stale"], f"Failed entries were {failed!r}"
    assert failed[0].get("Code") == "ReceiptHandleIsInvalid", (
        f"the stale entry failed with code {failed[0].get('Code')!r}")
    assert failed[0].get("Message") == "The input receipt handle is invalid.", (
        f"the stale entry's message was {failed[0].get('Message')!r}")
    assert failed[0].get("SenderFault") is True, (
        f"the stale entry's SenderFault was {failed[0].get('SenderFault')!r}")

    # Read until the kept message returns and the deleted one's own visibility timeout has lapsed,
    # so an undeleted message would have become receivable inside the window.
    seen: list[str] = []
    window_end = drop_hidden_until + 5
    deadline = time.monotonic() + _bound(ctx, _HOLD_S + 60)
    while ((keep_body not in seen or time.monotonic() < window_end)
           and time.monotonic() < deadline):
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        seen.extend(m["Body"] for m in got.get("Messages", []))
    assert keep_body in seen, (
        f"the message the batch never named did not return after its visibility lapsed: {seen!r}")
    assert time.monotonic() >= window_end, (
        "the read-back ended before the deleted message's visibility timeout lapsed")
    assert drop_body not in seen, f"the message the batch deleted came back: {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
