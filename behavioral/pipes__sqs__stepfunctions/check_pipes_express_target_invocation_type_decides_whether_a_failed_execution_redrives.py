"""pipes-express-target-invocation-type-decides-whether-a-failed-execution-redrives."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipes-express-target-invocation-type-decides-whether-a-failed-execution-redrives"
GROUP = "invocation-type"
SERVICES = ["pipes", "sqs", "stepfunctions"]

_TAG_VALUE = "pipes-express-invocation"
_TRANSITIONAL = {"CREATING", "UPDATING", "STARTING", "STOPPING", "DELETING"}
_NO_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
_VISIBILITY_S = 10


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
    name = ctx.unique_name(f"sim2real-xsvc-exinv-{label}")[:80]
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
    name = ctx.unique_name(f"sim2real-xsvc-exinv-{label}")[:64]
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
    iam.put_role_policy(
        RoleName=name,
        PolicyName="grants",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    return arn


def _express_machine(ctx, sfn, name: str, role_arn: str, witness_url: str) -> str:
    """An EXPRESS machine that copies its input to the witness queue and then fails."""
    definition = {
        "StartAt": "Witness",
        "States": {
            "Witness": {
                "Type": "Task",
                "Resource": "arn:aws:states:::sqs:sendMessage",
                "Parameters": {"QueueUrl": witness_url, "MessageBody.$": "States.JsonToString($)"},
                "ResultPath": None,
                "Next": "Refuse",
            },
            "Refuse": {"Type": "Fail", "Error": "RecordRefused", "Cause": "always fails"},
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


def _drain(sqs, url: str) -> list[dict]:
    resp = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1, VisibilityTimeout=0
    )
    return resp.get("Messages", [])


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
    """With an EXPRESS target, a REQUEST_RESPONSE pipe treats a failed execution as a failed record,
    so SQS redrives it to the source's dead-letter queue; FIRE_AND_FORGET consumes it on start.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-error-troubleshooting.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-event-target.html
    """
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    pipes = ctx.client("pipes")

    witness_url, witness_arn = _queue(ctx, sqs, "wit", {})
    legs = {}
    for mode, label in (("REQUEST_RESPONSE", "sync"), ("FIRE_AND_FORGET", "async")):
        dlq_url, dlq_arn = _queue(ctx, sqs, f"{label}-dlq", {})
        # One receive, then the next receive of an unprocessed record moves it to the DLQ.
        redrive = json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": "1"})
        attributes = {"VisibilityTimeout": str(_VISIBILITY_S), "RedrivePolicy": redrive}
        src_url, src_arn = _queue(ctx, sqs, f"{label}-src", attributes)
        legs[mode] = {"src_url": src_url, "src_arn": src_arn, "dlq_url": dlq_url}

    # The pipe role names the machine by its ARN before it exists, so the machine's create,
    # which retries until its newer role is usable, also covers the pipe role.
    partition = witness_arn.split(":")[1]
    machine_name = ctx.unique_name("sim2real-xsvc-exinv-sm")[:80]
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
                "Resource": [leg["src_arn"] for leg in legs.values()],
            },
            {
                "Effect": "Allow",
                "Action": ["states:StartExecution", "states:StartSyncExecution"],
                "Resource": machine_arn,
            },
        ],
    )
    machine_role = _role(
        ctx,
        iam,
        "sm",
        "states.amazonaws.com",
        [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": witness_arn}],
    )
    created = _express_machine(ctx, sfn, machine_name, machine_role, witness_url)
    assert created == machine_arn, f"CreateStateMachine returned {created!r}, not {machine_arn!r}"

    names = []
    ctx.on_cleanup(lambda: _pipes_gone(pipes, names))
    for mode, leg in legs.items():
        name = ctx.unique_name(f"sim2real-xsvc-exinv-{mode[:4].lower()}")[:64]
        pipes.create_pipe(
            Name=name,
            RoleArn=pipe_role,
            Source=leg["src_arn"],
            SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
            Target=machine_arn,
            TargetParameters={"StepFunctionStateMachineParameters": {"InvocationType": mode}},
            Tags={"sim2real": _TAG_VALUE},
        )
        names.append(name)
        leg["pipe"] = name
    for mode, leg in legs.items():
        described = _settle(
            lambda n=leg["pipe"]: pipes.describe_pipe(Name=n),
            lambda d: d["CurrentState"] not in _TRANSITIONAL,
            what=f"the {mode} pipe",
        )
        assert described["CurrentState"] == "RUNNING", (
            f"the {mode} pipe must reach RUNNING, got {described['CurrentState']!r}: "
            f"{described.get('StateReason')!r}"
        )
        echoed = described["TargetParameters"]["StepFunctionStateMachineParameters"]
        assert echoed == {"InvocationType": mode}, f"the {mode} pipe echoed {echoed!r}"

    # One send per leg at the same moment, so the legs differ only in the invocation type.
    for mode, leg in legs.items():
        leg["marker"] = ctx.unique_name(f"rec{mode[:4].lower()}")
        leg["body"] = json.dumps({"marker": leg["marker"]})
        sqs.send_message(QueueUrl=leg["src_url"], MessageBody=leg["body"])
    sent_at = time.monotonic()

    seen: list[str] = []

    def witnessed() -> set[str]:
        for msg in _drain(sqs, witness_url):
            seen.append(msg["Body"])
            sqs.delete_message(QueueUrl=witness_url, ReceiptHandle=msg["ReceiptHandle"])
        return {mode for mode, leg in legs.items() if any(leg["marker"] in b for b in seen)}

    started = _settle(witnessed, lambda modes: modes == set(legs), what="both executions")
    assert started == set(legs), f"executions ran for {sorted(started)!r}"

    sync = legs["REQUEST_RESPONSE"]
    redriven = _settle(
        lambda: [m["Body"] for m in _drain(sqs, sync["dlq_url"])],
        lambda bodies: bool(bodies),
        what="the REQUEST_RESPONSE record in its dead-letter queue",
    )
    latency = time.monotonic() - sent_at
    assert set(redriven) == {sync["body"]}, (
        f"the REQUEST_RESPONSE dead-letter queue must hold exactly the sent body "
        f"{sync['body']!r}, got {redriven!r}"
    )
    sync_depth = _settle(
        lambda: _depth(sqs, sync["src_url"]), lambda d: d == (0, 0), what="the sync source"
    )
    assert sync_depth == (0, 0), f"the sync source still holds {sync_depth!r}"

    # The async leg started its execution at the same moment; its record was deleted once
    # StartExecution returned, so the source empties and its dead-letter queue stays empty.
    fire = legs["FIRE_AND_FORGET"]
    fire_depth = _settle(
        lambda: _depth(sqs, fire["src_url"]), lambda d: d == (0, 0), what="the async source"
    )
    assert fire_depth == (0, 0), f"the async source still holds {fire_depth!r}"
    # A record the pipe kept would reappear after one visibility timeout and move to the
    # dead-letter queue on its next receive, which the sync leg shows takes ``latency``.
    window = 2 * _VISIBILITY_S + latency
    deadline = time.monotonic() + window
    stray: list[str] = []
    while True:
        stray.extend(m["Body"] for m in _drain(sqs, fire["dlq_url"]))
        if time.monotonic() >= deadline:
            break
        time.sleep(1)
    assert stray == [], (
        f"a FIRE_AND_FORGET record reached its dead-letter queue within {window:.0f}s: {stray!r}"
    )
    fire_dlq = _depth(sqs, fire["dlq_url"])
    assert fire_dlq == (0, 0), f"the FIRE_AND_FORGET dead-letter queue reports {fire_dlq!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
