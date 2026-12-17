"""pipes-state-machine-target-given-lambda-parameters-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipes-state-machine-target-given-lambda-parameters-rejected"
GROUP = "target-parameters"
SERVICES = ["pipes", "sqs", "stepfunctions"]

_TAG_VALUE = "pipes-sfn-param-kind"
_SETTLING = {"CREATING", "UPDATING", "STARTING", "STOPPING"}


def _wait(read, ok, *, label: str, budget_s: float = 240.0):
    """Poll ``read`` until ``ok`` holds for its value; raise with the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached within {budget_s}s, last saw {got!r}")
        time.sleep(2)


def _new_queue(ctx, sqs, suffix: str) -> tuple[str, str]:
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-xsvc-sfnparam-{suffix}")[:80],
        tags={"sim2real": _TAG_VALUE},
    )["QueueUrl"]

    def remove() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
                raise

    ctx.on_cleanup(remove)
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]
    return url, attrs["QueueArn"]


def _new_role(ctx, iam, suffix: str, service: str, grants: list) -> str:
    role_name = ctx.unique_name(f"sim2real-xsvc-sfnparam-{suffix}")[:64]
    arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": service},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}],
    )["Role"]["Arn"]

    def remove() -> None:
        try:
            for inline in iam.list_role_policies(RoleName=role_name)["PolicyNames"]:
                iam.delete_role_policy(RoleName=role_name, PolicyName=inline)
            iam.delete_role(RoleName=role_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(remove)
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="access",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": grants}),
    )
    return arn


def _relay_machine(ctx, sfn, name: str, role_arn: str, sink_url: str) -> str:
    """An EXPRESS machine that forwards its input to ``sink_url`` and succeeds."""
    definition = {
        "StartAt": "Forward",
        "States": {
            "Forward": {
                "Type": "Task",
                "Resource": "arn:aws:states:::sqs:sendMessage",
                "Parameters": {"QueueUrl": sink_url, "MessageBody.$": "States.JsonToString($)"},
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
            # Step Functions cannot assume a role IAM has not finished propagating.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 * (attempt + 1), 10))

    def remove() -> None:
        try:
            sfn.delete_state_machine(stateMachineArn=arn)
            _wait(
                lambda: sfn.describe_state_machine(stateMachineArn=arn)["status"],
                lambda status: status == "DELETING",
                label="state machine deletion",
                budget_s=60.0,
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise

    ctx.on_cleanup(remove)
    return arn


def _current(pipes, name: str) -> str | None:
    try:
        return pipes.describe_pipe(Name=name)["CurrentState"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _remove_pipes(pipes, made: list[str]) -> None:
    """Delete each pipe once it has settled, then wait until DescribePipe finds none of them."""
    for name in made:
        state = _wait(
            lambda n=name: _current(pipes, n),
            lambda s: s not in _SETTLING,
            label=f"pipe {name} settling before delete",
            budget_s=120.0,
        )
        if state in (None, "DELETING"):
            continue
        try:
            pipes.delete_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    _wait(
        lambda: [n for n in made if _current(pipes, n) is not None],
        lambda remaining: remaining == [],
        label="pipe deletion",
        budget_s=240.0,
    )


@tags(
    "axis:rejection",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A Step Functions target takes its invocation type only in StepFunctionStateMachineParameters:
    CreatePipe and UpdatePipe refuse LambdaFunctionParameters for it, and the running pipe keeps
    its parameters and still relays a record sent after both refusals through the state machine.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeTargetParameters.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_UpdatePipe.html
    """
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    pipes = ctx.client("pipes")

    source_url, source_arn = _new_queue(ctx, sqs, "src")
    sink_url, sink_arn = _new_queue(ctx, sqs, "sink")

    # The machine ARN is known before the machine exists, so the pipe role comes first and the
    # machine's create, retried until its own newer role is usable, follows both roles.
    partition = source_arn.split(":")[1]
    machine_name = ctx.unique_name("sim2real-xsvc-sfnparam-sm")[:80]
    machine_arn = f"arn:{partition}:states:{ctx.region}:{ctx.account}:stateMachine:{machine_name}"
    pipe_role = _new_role(
        ctx,
        iam,
        "pipe",
        "pipes.amazonaws.com",
        [
            {
                "Effect": "Allow",
                "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
                "Resource": source_arn,
            },
            {"Effect": "Allow", "Action": "states:StartSyncExecution", "Resource": machine_arn},
        ],
    )
    relay_role = _new_role(
        ctx,
        iam,
        "sm",
        "states.amazonaws.com",
        [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": sink_arn}],
    )
    made_arn = _relay_machine(ctx, sfn, machine_name, relay_role, sink_url)
    assert made_arn == machine_arn, f"CreateStateMachine returned {made_arn!r}, not {machine_arn!r}"

    made: list[str] = []
    ctx.on_cleanup(lambda: _remove_pipes(pipes, made))
    right = {"StepFunctionStateMachineParameters": {"InvocationType": "REQUEST_RESPONSE"}}
    wrong = {"LambdaFunctionParameters": {"InvocationType": "REQUEST_RESPONSE"}}

    def create(name: str, target_parameters: dict) -> dict:
        return pipes.create_pipe(
            Name=name,
            RoleArn=pipe_role,
            Source=source_arn,
            SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
            Target=machine_arn,
            TargetParameters=target_parameters,
            Tags={"sim2real": _TAG_VALUE},
        )

    def settled(label: str) -> dict:
        shown = _wait(
            lambda: pipes.describe_pipe(Name=good),
            lambda d: d["CurrentState"] not in _SETTLING,
            label=label,
        )
        assert shown["CurrentState"] == "RUNNING", (
            f"{label} must be RUNNING, got {shown['CurrentState']!r}: {shown.get('StateReason')!r}"
        )
        assert shown["TargetParameters"] == right, (
            f"{label} shows TargetParameters {shown['TargetParameters']!r}, expected {right!r}"
        )
        return shown

    relayed: list[str] = []

    def relay(token: str, label: str) -> None:
        sqs.send_message(QueueUrl=source_url, MessageBody=json.dumps({"token": token}))

        def arrived() -> bool:
            resp = sqs.receive_message(QueueUrl=sink_url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
            for msg in resp.get("Messages", []):
                relayed.append(msg["Body"])
                sqs.delete_message(QueueUrl=sink_url, ReceiptHandle=msg["ReceiptHandle"])
            return any(token in body for body in relayed)

        assert _wait(arrived, bool, label=label), relayed
        records = [r for body in relayed for r in json.loads(body) if token in r.get("body", "")]
        assert len(records) == 1 and records[0]["eventSource"] == "aws:sqs", (
            f"{label}: the state machine must receive the one SQS record carrying its token, "
            f"got {relayed!r}"
        )

    # Control: the member that belongs to a state machine target, carrying the same setting.
    good = ctx.unique_name("sim2real-xsvc-sfnparam-ok")[:64]
    create(good, right)
    made.append(good)
    settled("the control pipe")
    relay(ctx.unique_name("before"), "the record sent before the refusals")

    expected_message = json.dumps(
        {
            "ValidationErrorFields": [
                {
                    "Name": "LambdaFunctionParameters",
                    "Message": "Invalid target parameter provided for target.",
                }
            ]
        },
        separators=(",", ":"),
    )

    bad = ctx.unique_name("sim2real-xsvc-sfnparam-no")[:64]
    try:
        accepted = create(bad, wrong)
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        made.append(bad)
        raise AssertionError(
            f"CreatePipe accepted LambdaFunctionParameters for a state machine target: {accepted!r}"
        )
    assert refusal == ("ValidationException", expected_message), (
        f"CreatePipe with LambdaFunctionParameters on a state machine target gave {refusal!r}"
    )

    try:
        leaked = pipes.describe_pipe(Name=bad)
    except ClientError as exc:
        missing = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        made.append(bad)
        raise AssertionError(f"the refused pipe exists: {leaked!r}")
    assert missing == ("NotFoundException", f"Pipe {bad} does not exist."), (
        f"DescribePipe of the refused pipe gave {missing!r}"
    )

    try:
        updated = pipes.update_pipe(Name=good, RoleArn=pipe_role, TargetParameters=wrong)
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(
            f"UpdatePipe accepted LambdaFunctionParameters for a state machine target: {updated!r}"
        )
    assert refusal == ("ValidationException", expected_message), (
        f"UpdatePipe with LambdaFunctionParameters on a state machine target gave {refusal!r}"
    )

    # The refused update leaves the running pipe as it was, and it still drives the machine.
    settled("the control pipe after the refused update")
    relay(ctx.unique_name("after"), "the record sent after the refusals")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
