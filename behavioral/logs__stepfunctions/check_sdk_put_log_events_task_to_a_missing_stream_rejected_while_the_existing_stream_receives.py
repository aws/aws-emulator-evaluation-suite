"""sdk-put-log-events-task-to-a-missing-stream-rejected-while-the-existing-stream-receives."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-put-log-events-task-to-a-missing-stream-rejected-while-the-existing-stream-receives"
GROUP = "sdk-integration"
SERVICES = ["logs", "stepfunctions"]

_MISSING_NAME = "CloudWatchLogs.ResourceNotFoundException"
_MISSING_MSG = "The specified log stream does not exist."
# An express state machine stays DELETING for a minute or more before it stops describing.
_DELETING_WAIT_S = 420


def _cleanup(fn, *absent: str):
    """Run ``fn`` at teardown; only the resource's own not-found codes are swallowed."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _rejected(fn) -> tuple[str, str]:
    """The (code, message) of the refusal ``fn`` raises; a call that succeeds fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it returned {reply!r}")


def _machine_definition() -> str:
    """One PutLogEvents task; the missing-stream error name is caught apart from the rest."""
    def end(label: str) -> dict:
        return {"Type": "Pass", "Result": label, "ResultPath": "$.outcome", "End": True}

    return json.dumps({
        "StartAt": "Emit",
        "States": {
            "Emit": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:cloudwatchlogs:putLogEvents",
                "Parameters": {
                    "LogGroupName.$": "$.group",
                    "LogStreamName.$": "$.stream",
                    "LogEvents": [{"Timestamp.$": "$.at", "Message.$": "$.line"}],
                },
                "ResultPath": "$.emitted",
                "Catch": [
                    {"ErrorEquals": [_MISSING_NAME], "ResultPath": "$.trap", "Next": "NoStream"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.trap", "Next": "Unexpected"},
                ],
                "Next": "Emitted",
            },
            "Emitted": end("emitted"),
            "NoStream": end("no-stream"),
            "Unexpected": end("unexpected"),
        },
    })


def _remove_machine(sfn, arn: str) -> None:
    """Delete the workflow and read until it stops describing, so its role is deleted after it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _DELETING_WAIT_S
    gap = 2.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the workflow still describes {_DELETING_WAIT_S} s after its delete")
        time.sleep(gap)
        gap = min(gap * 1.5, 10.0)


def _emit(sfn, machine: str, group: str, stream: str, line: str) -> dict:
    for attempt in range(8):
        res = sfn.start_sync_execution(stateMachineArn=machine, input=json.dumps(
            {"group": group, "stream": stream, "line": line, "at": int(time.time() * 1000)}))
        assert res["status"] == "SUCCEEDED", (
            f"every outcome ends in a Pass state, yet the execution ended {res['status']!r}: "
            f"{res.get('error')!r} {res.get('cause')!r}")
        body = json.loads(res["output"])
        # A States.TaskFailed trap means the role was not assumable yet; IAM is propagating.
        if body.get("trap", {}).get("Error") != "States.TaskFailed" or attempt == 7:
            return body
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _messages(logs, group: str, stream: str, want: str) -> list[str]:
    """The stream's messages, read until ``want`` is among them (ingestion is not instant)."""
    seen: list[str] = []
    for _ in range(20):
        seen = [e["message"] for e in logs.get_log_events(
            logGroupName=group, logStreamName=stream, startFromHead=True)["events"]]
        if want in seen:
            return seen
        time.sleep(2)
    raise AssertionError(f"stream {stream!r} never showed {want!r}; it holds {seen!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A workflow's PutLogEvents task naming a log stream that does not exist fails as
    CloudWatchLogs.ResourceNotFoundException and creates no stream; the same task writes a line
    readable from an existing stream, and from the named stream once it is created.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/supported-services-awssdk.html
    """
    logs = ctx.client("logs")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-logput-")
    group = f"/{base}"
    present = "present-stream"
    absent = "absent-stream"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_cleanup(lambda: logs.delete_log_group(logGroupName=group),
                            "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=present)

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=base, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=base), "NoSuchEntity"))
    iam.put_role_policy(RoleName=base, PolicyName="emit-own-group", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "logs:PutLogEvents",
            "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:log-stream:*"}]}))
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role_policy(RoleName=base, PolicyName="emit-own-group"),
                            "NoSuchEntity"))

    machine = None
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=base, definition=_machine_definition(), roleArn=role, type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # a new role becomes assumable with no signal to poll
    ctx.on_cleanup(_cleanup(lambda m=machine: _remove_machine(sfn, m), "StateMachineDoesNotExist"))

    # Positive control: the existing stream receives the line once the grant is in effect.
    ok: dict = {}
    for attempt in range(8):
        ok = _emit(sfn, machine, group, present, "line into the present stream")
        if ok["outcome"] == "emitted":
            break
        time.sleep(min(2 ** attempt, 10))  # the inline grant propagates with no signal to poll
    assert ok["outcome"] == "emitted", f"the existing stream took {ok['outcome']!r}: {ok.get('trap')!r}"
    first = _messages(logs, group, present, "line into the present stream")
    assert first == ["line into the present stream"], f"the existing stream holds {first!r}"

    direct = _rejected(lambda: logs.get_log_events(logGroupName=group, logStreamName=absent))
    assert direct == ("ResourceNotFoundException", _MISSING_MSG), (
        f"reading the stream that was never created answered {direct!r}")

    miss = _emit(sfn, machine, group, absent, "line into the absent stream")
    assert miss["outcome"] == "no-stream", (
        f"the missing stream took {miss['outcome']!r} with {miss.get('trap')!r}")
    assert miss["trap"]["Error"] == _MISSING_NAME, f"the caught error is {miss['trap']['Error']!r}"
    lead = miss["trap"]["Cause"].split(" (Service:")[0]
    assert lead == _MISSING_MSG, f"the caught cause starts {lead!r}"
    assert "emitted" not in miss, f"the refused task still produced a result: {miss['emitted']!r}"
    streams = [s["logStreamName"] for page in logs.get_paginator("describe_log_streams").paginate(
        logGroupName=group) for s in page["logStreams"]]
    assert streams == [present], f"after the refused write the group holds streams {streams!r}"

    logs.create_log_stream(logGroupName=group, logStreamName=absent)
    healed = _emit(sfn, machine, group, absent, "line into the absent stream")
    assert healed["outcome"] == "emitted", (
        f"once the stream exists the same input took {healed['outcome']!r}: {healed.get('trap')!r}")
    lines = _messages(logs, group, absent, "line into the absent stream")
    assert lines == ["line into the absent stream"], f"the created stream holds {lines!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
