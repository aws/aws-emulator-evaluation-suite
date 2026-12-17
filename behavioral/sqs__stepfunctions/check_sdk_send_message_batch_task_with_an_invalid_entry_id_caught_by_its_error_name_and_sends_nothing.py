"""sdk-send-message-batch-task-with-an-invalid-entry-id-caught-by-its-error-name-and-sends-nothing."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-send-message-batch-task-with-an-invalid-entry-id-caught-by-its-error-name-and-sends-nothing"
GROUP = "sdk-integration-error-names"
SERVICES = ["sqs", "stepfunctions"]

_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_ERROR_NAME = "Sqs.InvalidBatchEntryIdException"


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


def _retire_machine(sfn, arn: str) -> None:
    """Delete the machine and wait until it reads DELETING or is gone.

    Its executions were all synchronous and have ended, so a DELETING machine holds no role use.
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


def _drain(sqs, url: str) -> list[str]:
    """One long-poll read of ``url``, deleting what it returns."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    bodies = []
    for msg in got.get("Messages", []):
        bodies.append(msg["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


def _collect(sqs, url: str, want: set[str], budget_s: float) -> tuple[float, list[str]]:
    """``(seconds, bodies)`` read until every body in ``want`` has arrived or the budget ends."""
    start = time.monotonic()
    seen: list[str] = []
    while not want <= set(seen) and time.monotonic() - start < budget_s:
        seen.extend(_drain(sqs, url))
    return time.monotonic() - start, seen


def _batch(ctx, *ids: str) -> list[dict]:
    """Batch entries under ``ids``, each with its own fresh body."""
    return [{"Id": i, "MessageBody": ctx.unique_name(f"batch-{len(i)}-")} for i in ids]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Step Functions SDK SendMessageBatch task whose batch holds one malformed entry Id fails
    as Sqs.InvalidBatchEntryIdException, which a Catch matches, and sends none of the batch.
    """
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-batchsend-"), tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_QUEUE_GONE))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-xsvc-batchsend-")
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
    iam.put_role_policy(RoleName=role, PolicyName="batch-send", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="batch-send"), "NoSuchEntity"))

    definition = json.dumps({
        "StartAt": "SendBatch",
        "States": {
            "SendBatch": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:sqs:sendMessageBatch",
                "Parameters": {"QueueUrl.$": "$.queue", "Entries.$": "$.entries"},
                "Catch": [{"ErrorEquals": [_ERROR_NAME], "ResultPath": "$.fault",
                           "Next": "BatchRefused"}],
                "End": True,
            },
            "BatchRefused": {"Type": "Pass", "OutputPath": "$.fault", "End": True},
        },
    })
    machine = None
    for attempt in range(8):
        try:
            machine = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-xsvc-batchsend-"), definition=definition,
                roleArn=role_arn, type="EXPRESS", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda m=machine: _retire_machine(sfn, m))

    def execute(entries: list[dict]) -> dict:
        return sfn.start_sync_execution(
            stateMachineArn=machine, input=json.dumps({"queue": url, "entries": entries}))

    # A new role becomes usable with no signal to poll; the well-formed batch waits that out.
    control = _batch(ctx, "first", "second")
    for attempt in range(8):
        done = execute(control)
        if done["status"] == "SUCCEEDED":
            break
        time.sleep(min(2 ** attempt, 15))
    assert done["status"] == "SUCCEEDED", (
        f"the well-formed batch ended {done['status']!r}: {done.get('cause')!r}")
    sent = json.loads(done["output"])
    assert sorted(e["Id"] for e in sent.get("Successful", [])) == ["first", "second"], (
        f"the well-formed batch reported Successful {sent.get('Successful')!r}")
    assert sent.get("Failed", []) == [], f"the well-formed batch reported Failed {sent['Failed']!r}"
    control_bodies = {e["MessageBody"] for e in control}
    latency, seen = _collect(sqs, url, control_bodies, _bound(ctx, 60))
    assert set(seen) == control_bodies, (
        f"the well-formed batch's two bodies did not both arrive; read {seen!r}")

    broken = _batch(ctx, "fine", "not valid!")
    refused = execute(broken)
    assert refused["status"] == "SUCCEEDED", (
        f"the Catch on {_ERROR_NAME} did not take the refusal; execution ended "
        f"{refused['status']!r} with error {refused.get('error')!r}")
    fault = json.loads(refused["output"])
    assert fault.get("Error") == _ERROR_NAME, f"the caught error was named {fault.get('Error')!r}"

    window = max(10.0, 3 * latency)
    stray: list[str] = []
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        stray.extend(_drain(sqs, url))
    assert stray == [], (
        f"a refused batch still enqueued {len(stray)} message(s), the valid entry among them: "
        f"{stray!r}")

    repaired = [dict(broken[0]), {"Id": "fixed", "MessageBody": broken[1]["MessageBody"]}]
    done = execute(repaired)
    assert done["status"] == "SUCCEEDED", (
        f"the repaired batch ended {done['status']!r}: {done.get('cause')!r}")
    out = json.loads(done["output"])
    assert "Error" not in out, f"the repaired batch was caught as {out.get('Error')!r}"
    assert sorted(e["Id"] for e in out.get("Successful", [])) == ["fine", "fixed"], (
        f"the repaired batch reported Successful {out.get('Successful')!r}")
    repaired_bodies = {e["MessageBody"] for e in repaired}
    _, seen = _collect(sqs, url, repaired_bodies, _bound(ctx, 60))
    assert set(seen) == repaired_bodies, (
        f"the repaired batch's two bodies did not both arrive; read {seen!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
