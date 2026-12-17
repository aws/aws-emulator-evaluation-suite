"""pipes-express-target-batch-item-failures-redrive-only-the-named-records."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipes-express-target-batch-item-failures-redrive-only-the-named-records"
GROUP = "partial-batch"
SERVICES = ["pipes", "sqs", "stepfunctions"]

_TAG_VALUE = "pipes-express-partial"
_TRANSITIONAL = {"CREATING", "UPDATING", "STARTING", "STOPPING", "DELETING"}
_NO_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"


def _settle(read, done, *, what: str, budget_s: float = 240.0):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _queue(ctx, sqs, label: str, attributes: dict) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-exbif-{label}")[:80]
    url = sqs.create_queue(
        QueueName=name, Attributes=attributes, tags={"sim2real": _TAG_VALUE}
    )["QueueUrl"]

    def drop() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _NO_QUEUE:
                raise

    ctx.on_cleanup(drop)
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    return url, arn


def _role(ctx, iam, label: str, principal: str, statements: list) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-exbif-{label}")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}],
    )["Role"]["Arn"]

    def drop() -> None:
        try:
            for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
                iam.delete_role_policy(RoleName=name, PolicyName=policy)
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop)
    if statements:
        iam.put_role_policy(
            RoleName=name,
            PolicyName="grants",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )
    return arn


def _express_machine(ctx, sfn, name: str, role_arn: str) -> str:
    """An EXPRESS machine reporting every record whose body holds REFUSE as a batch item failure."""
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Report",
        "States": {
            "Report": {
                "Type": "Pass",
                "Output": (
                    "{% {'batchItemFailures': [$states.input[$contains(body, 'REFUSE')]"
                    ".{'itemIdentifier': messageId}]} %}"
                ),
                "End": True,
            }
        },
    }
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(definition),
                roleArn=role_arn,
                type="EXPRESS",
                tags=[{"key": "sim2real", "value": _TAG_VALUE}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A role made moments ago is not yet assumable by Step Functions.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 * (attempt + 1), 10))

    def drop() -> None:
        try:
            sfn.delete_state_machine(stateMachineArn=arn)
            _settle(
                lambda: sfn.describe_state_machine(stateMachineArn=arn)["status"],
                lambda status: status == "DELETING",
                what="state machine delete",
                budget_s=60.0,
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise

    ctx.on_cleanup(drop)
    return arn


def _state(pipes, name: str) -> str | None:
    try:
        return pipes.describe_pipe(Name=name)["CurrentState"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _pipes_gone(pipes, names: list[str]) -> None:
    """Delete every pipe once it is out of a transitional state, then wait until all are gone."""
    for name in names:
        state = _settle(
            lambda n=name: _state(pipes, n),
            lambda s: s not in _TRANSITIONAL or s == "DELETING",
            what=f"pipe {name} before delete",
            budget_s=120.0,
        )
        if state is None or state == "DELETING":
            continue
        try:
            pipes.delete_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    _settle(
        lambda: [n for n in names if _state(pipes, n) is not None],
        lambda left: not left,
        what="pipe deletes",
        budget_s=240.0,
    )


def _bodies(sqs, url: str) -> set[str]:
    """Bodies a receive sees now, left visible so a later read sees them again."""
    resp = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1, VisibilityTimeout=0
    )
    return {m["Body"] for m in resp.get("Messages", [])}


def _depth(sqs, url: str) -> tuple[int, int]:
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return (
        int(attrs["ApproximateNumberOfMessages"]),
        int(attrs["ApproximateNumberOfMessagesNotVisible"]),
    )


@tags(
    "axis:happy-path",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "concern:eventing",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A REQUEST_RESPONSE EXPRESS target that returns batchItemFailures fails only the records it
    names: SQS redrives exactly those to the source's dead-letter queue and the rest are deleted.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-batching-concurrency.html
    """
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    pipes = ctx.client("pipes")

    dlq_url, dlq_arn = _queue(ctx, sqs, "dlq", {})
    # One receive, then the next receive of a record the target failed moves it to the DLQ.
    redrive = json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": "1"})
    src_url, src_arn = _queue(
        ctx, sqs, "src", {"VisibilityTimeout": "10", "RedrivePolicy": redrive}
    )

    # The pipe role names the machine by its ARN before it exists, so the machine's create,
    # which retries until its newer role is usable, also covers the pipe role.
    partition = src_arn.split(":")[1]
    machine_name = ctx.unique_name("sim2real-xsvc-exbif-sm")[:80]
    machine_arn = f"arn:{partition}:states:{ctx.region}:{ctx.account}:stateMachine:{machine_name}"
    pipe_role = _role(
        ctx,
        iam,
        "pipe",
        "pipes.amazonaws.com",
        [
            {
                "Effect": "Allow",
                "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
                "Resource": src_arn,
            },
            {"Effect": "Allow", "Action": "states:StartSyncExecution", "Resource": machine_arn},
        ],
    )
    machine_role = _role(
        ctx,
        iam,
        "sm",
        "states.amazonaws.com",
        [],
    )
    created = _express_machine(ctx, sfn, machine_name, machine_role)
    assert created == machine_arn, f"CreateStateMachine returned {created!r}, not {machine_arn!r}"

    names: list[str] = []
    ctx.on_cleanup(lambda: _pipes_gone(pipes, names))
    pipe_name = ctx.unique_name("sim2real-xsvc-exbif-pipe")[:64]
    pipes.create_pipe(
        Name=pipe_name,
        RoleArn=pipe_role,
        Source=src_arn,
        SourceParameters={"SqsQueueParameters": {"BatchSize": 10}},
        Target=machine_arn,
        TargetParameters={
            "StepFunctionStateMachineParameters": {"InvocationType": "REQUEST_RESPONSE"}
        },
        Tags={"sim2real": _TAG_VALUE},
    )
    names.append(pipe_name)
    described = _settle(
        lambda: pipes.describe_pipe(Name=pipe_name),
        lambda d: d["CurrentState"] not in _TRANSITIONAL,
        what="the pipe",
    )
    assert described["CurrentState"] == "RUNNING", (
        f"the pipe must reach RUNNING, got {described['CurrentState']!r}: "
        f"{described.get('StateReason')!r}"
    )

    run_id = ctx.unique_name("b")
    refused = {json.dumps({"run": run_id, "n": n, "verdict": "REFUSE"}) for n in (1, 2)}
    kept = {json.dumps({"run": run_id, "n": n, "verdict": "keep"}) for n in (3, 4, 5)}
    entries = [{"Id": f"m{i}", "MessageBody": body} for i, body in enumerate(sorted(refused | kept))]
    sent = sqs.send_message_batch(QueueUrl=src_url, Entries=entries)
    assert not sent.get("Failed"), f"SendMessageBatch failed entries: {sent.get('Failed')!r}"

    seen: set[str] = set()

    def redriven() -> set[str]:
        seen.update(_bodies(sqs, dlq_url))
        return seen

    _settle(redriven, lambda got: refused <= got, what="the refused records in the DLQ")
    # Once the source holds nothing, no record is left that could still be moved to the DLQ.
    left = _settle(lambda: _depth(sqs, src_url), lambda d: d == (0, 0), what="the source queue")
    assert left == (0, 0), f"the source still holds {left!r}"
    for _ in range(3):
        redriven()
    assert seen == refused, (
        f"the dead-letter queue must hold exactly the {len(refused)} refused records; "
        f"extra {sorted(seen - refused)!r}, missing {sorted(refused - seen)!r}"
    )
    dlq_depth = _settle(
        lambda: _depth(sqs, dlq_url),
        lambda d: d[0] + d[1] == len(refused),
        what="the dead-letter queue depth",
    )
    assert sum(dlq_depth) == len(refused), f"the dead-letter queue reports {dlq_depth!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
