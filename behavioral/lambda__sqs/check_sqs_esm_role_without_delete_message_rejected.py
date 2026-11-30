"""sqs-esm-role-without-delete-message-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-role-without-delete-message-rejected"
GROUP = "event-source-mapping"
SERVICES = ["lambda", "sqs"]

_HANDLER = "def handler(event, context):\n    return {'records': len(event.get('Records', []))}\n"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _queue_policy(queue_arn: str, actions: list[str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": actions, "Resource": queue_arn},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": "*"},
        ],
    })


def _zip_source() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> None:
    """Create the function, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip_source()}, Timeout=10, Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assume" not in msg:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the execution role never became assumable by Lambda")


def _delete_mapping(lam, uuid: str) -> None:
    lam.delete_event_source_mapping(UUID=uuid)
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("event source mapping still present 40s after its delete")


def _wait_state(lam, uuid: str, want: str) -> None:
    deadline = time.monotonic() + 120
    state = None
    while time.monotonic() < deadline:
        state = lam.get_event_source_mapping(UUID=uuid)["State"]
        if state == want:
            return
        time.sleep(3)
    raise AssertionError(f"mapping state stayed {state!r}, expected {want!r}")


def _queue_counts(sqs, url: str) -> tuple[int, int]:
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return (int(attrs["ApproximateNumberOfMessages"]),
            int(attrs["ApproximateNumberOfMessagesNotVisible"]))


def _poll_counts(sqs, url: str, want: tuple[int, int], budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    counts = None
    while time.monotonic() < deadline:
        counts = _queue_counts(sqs, url)
        if counts == want:
            return
        time.sleep(3)
    raise AssertionError(f"queue (visible, in-flight) stayed {counts!r}, expected {want!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:eventing",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """An SQS event source mapping is refused when the execution role lacks sqs:DeleteMessage,
    and once the role grants it the identical mapping consumes and deletes a queued message.
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    queue_name = ctx.unique_name("sim2real-xsvc-nodel-q-")
    url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role_name = ctx.unique_name("sim2real-xsvc-nodel-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="queue-read",
        PolicyDocument=_queue_policy(queue_arn, ["sqs:ReceiveMessage", "sqs:GetQueueAttributes"]),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="queue-read"),
        "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-nodel-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    sqs.send_message(QueueUrl=url, MessageBody=json.dumps({"order": 1}))
    _poll_counts(sqs, url, (1, 0), 60)

    expected = "The function execution role does not have permissions to call DeleteMessage on SQS"
    granted = ("ReceiveMessage", "GetQueueAttributes")
    refusal = None
    for attempt in range(10):
        try:
            made = lam.create_event_source_mapping(
                EventSourceArn=queue_arn, FunctionName=fn, BatchSize=1, Enabled=False)
        except ClientError as exc:
            refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            # A permission the role does grant may not have propagated yet.
            if any(f"call {action} on SQS" in refusal[1] for action in granted):
                time.sleep(min(2 ** attempt, 15))
                continue
            break
        ctx.on_cleanup(_teardown(lambda u=made["UUID"]: _delete_mapping(lam, u),
                                 "ResourceNotFoundException"))
        raise AssertionError(
            f"a mapping was created for a role without sqs:DeleteMessage: state {made['State']!r}")
    assert refusal == ("InvalidParameterValueException", expected), (
        f"refusal for a role without sqs:DeleteMessage was {refusal!r}")

    listed = lam.list_event_source_mappings(EventSourceArn=queue_arn, FunctionName=fn)
    assert listed["EventSourceMappings"] == [], (
        f"the refused create left {len(listed['EventSourceMappings'])} mapping(s)")
    assert _queue_counts(sqs, url) == (1, 0), "the queued message moved while no mapping existed"

    iam.put_role_policy(
        RoleName=role_name, PolicyName="queue-read",
        PolicyDocument=_queue_policy(
            queue_arn, ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]),
    )
    uuid = None
    for attempt in range(10):
        try:
            uuid = lam.create_event_source_mapping(
                EventSourceArn=queue_arn, FunctionName=fn, BatchSize=1, Enabled=True)["UUID"]
            break
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if got != ("InvalidParameterValueException", expected):
                raise
            time.sleep(min(2 ** attempt, 15))
    assert uuid is not None, "the mapping was still refused after the role granted sqs:DeleteMessage"
    ctx.on_cleanup(_teardown(lambda u=uuid: _delete_mapping(lam, u), "ResourceNotFoundException"))
    _wait_state(lam, uuid, "Enabled")

    _poll_counts(sqs, url, (0, 0), 180)
    mapping = lam.get_event_source_mapping(UUID=uuid)
    assert mapping["EventSourceArn"] == queue_arn and mapping["FunctionArn"].endswith(f":{fn}"), (
        f"mapping names source {mapping['EventSourceArn']!r} and function {mapping['FunctionArn']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
