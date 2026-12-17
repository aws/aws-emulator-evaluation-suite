"""cloudwatch-logs-target-static-timestamp-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudwatch-logs-target-static-timestamp-rejected"
GROUP = "cross-service"
SERVICES = ["logs", "pipes"]

_LABEL = {"sim2real": "logs-pipe-timestamp"}
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "pipes.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _state(pipes, name: str) -> str:
    try:
        return pipes.describe_pipe(Name=name)["CurrentState"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "GONE"
        raise


def _poll_state(ctx, pipes, name: str, done: tuple, cap_s: float) -> str:
    """Read the pipe's state until it is one of ``done``, within cap_s and the run's time left."""
    deadline = time.monotonic() + min(cap_s, max((ctx.time_left() or 900.0) - 20, 5))
    while True:
        state = _state(pipes, name)
        if state in done:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe {name} still {state!r} after waiting for one of {done!r}")
        time.sleep(2)


def _remove_pipe(ctx, pipes, name: str) -> None:
    _teardown(lambda: pipes.delete_pipe(Name=name), "NotFoundException")()
    _poll_state(ctx, pipes, name, ("GONE",), 240)


def _remove_role(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A log-group target's Timestamp must be a JSON path into the event: a fixed epoch value is
    refused and no pipe is created, while the same pipe with a path delivers a queued message as a
    log event stamped with the value that path selects.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeTargetCloudWatchLogsParameters.html
    """
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-tsq-")[:80], tags=_LABEL)[
        "QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    group = ctx.unique_name("sim2real-xsvc-tslg-")
    logs.create_log_group(logGroupName=group, tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    group_arn = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"][0]["logGroupArn"]

    role = ctx.unique_name("sim2real-xsvc-tsrole-")[:64]
    policy = "pipe-access"
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, role, policy))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": queue_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
            {"Effect": "Allow", "Resource": f"{group_arn}:*",
             "Action": ["logs:CreateLogStream", "logs:PutLogEvents"]},
        ],
    }))

    def create(name: str, timestamp: str):
        return pipes.create_pipe(
            Name=name, RoleArn=role_arn, Source=queue_arn, Target=group_arn,
            TargetParameters={"CloudWatchLogsParameters": {"Timestamp": timestamp}}, Tags=_LABEL,
        )

    refused = ctx.unique_name("sim2real-xsvc-tsbad-")[:64]
    ctx.on_cleanup(lambda: _remove_pipe(ctx, pipes, refused))
    static = "1700000000000"
    got = _refusal(lambda: create(refused, static))
    pattern = "^\\$(\\.[\\w/_-]+(\\[(\\d+|\\*)\\])*)*$"
    expected = (
        "ValidationException",
        f'[ECMA 262 regex "{pattern}" does not match input string "{static}"]',
    )
    assert got == expected, f"a static Timestamp was answered {got!r}, expected {expected!r}"
    assert _state(pipes, refused) == "GONE", "the refused pipe exists after its create was refused"

    accepted = ctx.unique_name("sim2real-xsvc-tsok-")[:64]
    ctx.on_cleanup(lambda: _remove_pipe(ctx, pipes, accepted))
    for attempt in range(8):  # the new role can take a few seconds to become assumable
        try:
            create(accepted, "$.body.occurredAt")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    state = _poll_state(ctx, pipes, accepted, ("RUNNING", "CREATE_FAILED", "STOPPED"), 300)
    assert state == "RUNNING", f"the pipe with a Timestamp path settled in {state!r}, not RUNNING"
    echoed = pipes.describe_pipe(Name=accepted)["TargetParameters"]["CloudWatchLogsParameters"]
    assert echoed == {"Timestamp": "$.body.occurredAt"}, (
        f"DescribePipe echoed {echoed!r} for the accepted pipe's Timestamp path"
    )

    occurred = int(time.time() * 1000) - 5_400_000  # 90 minutes back, never the delivery time
    sqs.send_message(QueueUrl=url, MessageBody=json.dumps({"occurredAt": occurred}))
    deadline = time.monotonic() + min(240, max((ctx.time_left() or 900.0) - 20, 5))
    while not (events := logs.filter_log_events(logGroupName=group)["events"]):
        if time.monotonic() > deadline:
            raise AssertionError("the accepted pipe delivered no log event to its log group")
        time.sleep(2)
    stamps = [ev["timestamp"] for ev in events]
    assert stamps == [occurred], (
        f"the log group held events stamped {stamps!r}, expected one at the body's {occurred!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
