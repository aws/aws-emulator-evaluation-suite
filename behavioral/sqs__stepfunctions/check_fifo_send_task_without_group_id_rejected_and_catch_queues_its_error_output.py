"""fifo-send-task-without-group-id-rejected-and-catch-queues-its-error-output."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-send-task-without-group-id-rejected-and-catch-queues-its-error-output"

GROUP = "error-handling"

SERVICES = ["sqs", "stepfunctions"]

_SQS_ERROR = "SQS.AmazonSQSException"
_NO_GROUP = "The request must contain the parameter MessageGroupId."
_GONE_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
_UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"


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


def _unpropagated(cause: str) -> bool:
    """Whether a task failure is the new role's trust or grant not yet in effect."""
    return "is not authorized to assume the provided role" in cause or "AccessDenied" in cause


def _wait_s(ctx, cap: float, margin: float = 45.0) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - margin))


def _make_queue(ctx, sqs, stem: str, fifo: bool) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-") + (".fifo" if fifo else "")
    attrs = {"FifoQueue": "true", "ContentBasedDeduplication": "true"} if fifo else {}
    url = sqs.create_queue(QueueName=name, Attributes=attrs, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE_QUEUE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    assert arn.endswith(f":{ctx.account}:{name}"), f"queue ARN {arn!r} does not name {name!r}"
    return url, arn


def _make_role(ctx, iam, queue_arns: list[str]) -> str:
    name = ctx.unique_name("sim2real-xsvc-fifofault-")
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
    role_arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arns}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="enqueue", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="enqueue"),
            "NoSuchEntity",
        )
    )
    return role_arn


def _definition(faults_url: str) -> str:
    """A send task whose request comes whole from the input; its SQS refusal goes to a reporter."""
    return json.dumps(
        {
            "QueryLanguage": "JSONata",
            "StartAt": "Enqueue",
            "States": {
                "Enqueue": {
                    "Type": "Task",
                    "Resource": "arn:aws:states:::sqs:sendMessage",
                    "Arguments": "{% $states.input.request %}",
                    "Output": "{% {'MessageId': $states.result.MessageId} %}",
                    "Catch": [{"ErrorEquals": [_SQS_ERROR], "Next": "ReportFault"}],
                    "End": True,
                },
                "ReportFault": {
                    "Type": "Task",
                    "Resource": "arn:aws:states:::sqs:sendMessage",
                    "Arguments": {"QueueUrl": faults_url, "MessageBody": "{% $states.input %}"},
                    "Output": "{% {'ReportedId': $states.result.MessageId} %}",
                    "End": True,
                },
            },
        }
    )


def _drop_state_machine(sfn, arn: str) -> None:
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 240
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("state machine still described 240 s after its delete")
        time.sleep(2)


def _make_state_machine(ctx, sfn, role_arn: str, definition: str) -> str:
    """Create the machine; a new role is refused until its trust reaches Step Functions."""
    name = ctx.unique_name("sim2real-xsvc-fifofault-sm-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=definition,
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
            continue
        ctx.on_cleanup(
            _teardown(lambda a=arn: _drop_state_machine(sfn, a), "StateMachineDoesNotExist")
        )
        return arn
    raise AssertionError("unreachable")


def _halt(sfn, arn: str) -> None:
    """Stop the execution if it still runs and wait until it reports a terminal status."""
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)
    deadline = time.monotonic() + 30
    while True:
        if sfn.describe_execution(executionArn=arn)["status"] != "RUNNING":
            return
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING 30 s after StopExecution")
        time.sleep(1)


def _execute(ctx, sfn, sm_arn: str, request: dict) -> tuple[str, dict]:
    """Start one execution with ``request`` and return its ARN and terminal description."""
    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn, input=json.dumps({"request": request})
    )["executionArn"]
    ctx.on_cleanup(lambda a=exec_arn: _halt(sfn, a))
    deadline = time.monotonic() + _wait_s(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return exec_arn, desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {request!r}")
        time.sleep(1)


def _failed_tasks(sfn, exec_arn: str) -> list[dict]:
    """The taskFailedEventDetails of every TaskFailed event in the execution's history."""
    found, token = [], None
    while True:
        page = sfn.get_execution_history(
            executionArn=exec_arn, maxResults=100, **({"nextToken": token} if token else {})
        )
        found += [e["taskFailedEventDetails"] for e in page["events"] if e["type"] == "TaskFailed"]
        token = page.get("nextToken")
        if not token:
            return found


def _take(sqs, url: str) -> list[dict]:
    """Receive what the queue holds now and delete each message taken."""
    got = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2, VisibilityTimeout=60
    ).get("Messages", [])
    for msg in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return got


def _collect(ctx, sqs, url: str, want) -> dict:
    """Message bodies by MessageId until ``want`` holds for one of them, within a bounded wait."""
    seen: dict = {}
    deadline = time.monotonic() + _wait_s(ctx, 60.0)
    while True:
        for msg in _take(sqs, url):
            seen[msg["MessageId"]] = msg["Body"]
        if any(want(mid, body) for mid, body in seen.items()):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"the expected message never arrived; the queue gave {seen!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A FIFO queue refuses a send task without a MessageGroupId; a Catch with no Output passes the
    error output alone to the next state, which queues exactly the Error and Cause history records.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    fifo_url, fifo_arn = _make_queue(ctx, sqs, "orders", fifo=True)
    faults_url, faults_arn = _make_queue(ctx, sqs, "faults", fifo=False)
    role_arn = _make_role(ctx, iam, [fifo_arn, faults_arn])
    sm_arn = _make_state_machine(ctx, sfn, role_arn, _definition(faults_url))

    # The legal neighbour: the same request with a MessageGroupId is accepted by the FIFO queue.
    control_body = json.dumps({"order": ctx.unique_name("ord-")})
    grouped = {"QueueUrl": fifo_url, "MessageBody": control_body, "MessageGroupId": "line-1"}
    for attempt in range(6):
        control_arn, control = _execute(ctx, sfn, sm_arn, grouped)
        if control["status"] == "SUCCEEDED" and "MessageId" in json.loads(control["output"]):
            break
        causes = [d.get("cause", "") for d in _failed_tasks(sfn, control_arn)]
        # A fresh role and its grant reach Step Functions and SQS late; nothing else is retried.
        if attempt == 5 or not causes or not all(_unpropagated(c) for c in causes):
            raise AssertionError(
                f"the grouped send ended {control['status']!r} with output "
                f"{control.get('output')!r} and task failures {causes!r}"
            )
        _take(sqs, faults_url)
        time.sleep(min(2 ** (attempt + 1), 20))
    sent_id = json.loads(control["output"])["MessageId"]
    assert re.fullmatch(_UUID, sent_id), f"the grouped send returned MessageId {sent_id!r}"
    arrived = _collect(ctx, sqs, fifo_url, lambda mid, body: mid == sent_id)
    assert arrived[sent_id] == control_body, (
        f"the FIFO queue delivered {arrived[sent_id]!r} for the grouped send, not {control_body!r}"
    )
    assert _failed_tasks(sfn, control_arn) == [], "the accepted grouped send recorded a TaskFailed"

    # The one break: the MessageGroupId is left out.
    refused_body = json.dumps({"order": ctx.unique_name("ord-")})
    ungrouped = {"QueueUrl": fifo_url, "MessageBody": refused_body}
    refused_arn, refused = _execute(ctx, sfn, sm_arn, ungrouped)
    assert refused["status"] == "SUCCEEDED", (
        f"the caught refusal ended {refused['status']!r}: {refused.get('error')!r} "
        f"{refused.get('cause')!r}"
    )
    failures = _failed_tasks(sfn, refused_arn)
    assert len(failures) == 1, f"expected one TaskFailed event, history holds {failures!r}"
    failure = failures[0]
    assert (failure["resourceType"], failure["resource"], failure["error"]) == (
        "sqs",
        "sendMessage",
        _SQS_ERROR,
    ), f"the refused send was recorded as {failure!r}"
    cause = failure.get("cause", "")
    pattern = (
        re.escape(_NO_GROUP)
        + r" \(Service: AmazonSQS; Status Code: 400; Error Code: MissingParameter; "
        + r"Request ID: " + _UUID + r"; Proxy: null\)"
    )
    assert re.fullmatch(pattern, cause), f"the refused send's cause was {cause!r}"

    # Where the caught error lands: the reporter queued the error output and nothing else.
    reported = json.loads(refused["output"])
    assert "ReportedId" in reported, f"the caught refusal's output was {reported!r}"
    reported_id = reported["ReportedId"]
    assert re.fullmatch(_UUID, reported_id), f"the reporter returned MessageId {reported_id!r}"
    expected = {"Error": _SQS_ERROR, "Cause": cause}
    faults = _collect(ctx, sqs, faults_url, lambda mid, body: mid == reported_id)
    assert json.loads(faults[reported_id]) == expected, (
        f"the faults queue carried {faults[reported_id]!r}, not the error output {expected!r}"
    )

    # The refused message never entered the FIFO queue; its counts settle after the delete.
    stray = _take(sqs, fifo_url)
    assert stray == [], f"the FIFO queue gave {stray!r} after the refused send"
    empty = {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}
    deadline = time.monotonic() + _wait_s(ctx, 90.0)
    while True:
        counts = sqs.get_queue_attributes(QueueUrl=fifo_url, AttributeNames=list(empty))[
            "Attributes"
        ]
        if counts == empty:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the FIFO queue still counts {counts!r} after the refused send")
        time.sleep(2)

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
