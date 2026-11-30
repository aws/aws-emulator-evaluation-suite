"""start-command-execution-reused-token-with-changed-timeout-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError, EndpointConnectionError

from behavioral_harness import tags

CHECK = "start-command-execution-reused-token-with-changed-timeout-rejected"
GROUP = "command-execution-idempotency"
SERVICES = ["iot-jobs-data"]

_SETTLE_S = 120.0
_TOKEN_CONFLICT = "Client token was previously used and hasn't been expired yet."


def _device_plane(ctx):
    """The iot control client and an iot-jobs-data client on the account's Data-ATS host."""
    iot = ctx.client("iot")
    address = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    return iot, ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(address))


def _refusal(call):
    """(code, HTTP status, message) of the error call() raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return error.get("Code"), status, error.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded with {answer!r}")


def _until(read, done, what):
    """read() until done(value) holds; a fresh Data-ATS host may refuse connections briefly."""
    deadline = time.monotonic() + _SETTLE_S
    seen = None
    while True:
        try:
            seen = read()
            if done(seen):
                return seen
        except (ClientError, EndpointConnectionError) as exc:
            seen = exc
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {_SETTLE_S}s; last read {seen!r}")
        time.sleep(2)


def _executions(iot, command_arn):
    """Every execution of command_arn started in the last hour, following nextToken."""
    since = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1))
    found, token = [], None
    while True:
        extra = {"nextToken": token} if token else {}
        page = iot.list_command_executions(
            commandArn=command_arn, startedTimeFilter={"after": since.strftime("%Y-%m-%dT%H:%M")},
            **extra,
        )
        found.extend(page.get("commandExecutions", []))
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Reusing a clientToken with a different executionTimeoutSeconds is refused 409 ConflictException
    and mints nothing: the command keeps one execution with the first timeout, and the original
    request replayed with that token still returns the same executionId.
    """
    iot, plane = _device_plane(ctx)

    device = ctx.unique_name("sim2real-behav-jdcf-dev-")
    iot.create_thing(thingName=device)
    ctx.on_cleanup(lambda: iot.delete_thing(thingName=device))
    device_arn = iot.describe_thing(thingName=device)["thingArn"]

    command_id = ctx.unique_name("sim2real-behav-jdcf-cmd-")
    command_arn = iot.create_command(
        commandId=command_id, namespace="AWS-IoT", displayName="sim2real token reuse",
        payload={"content": b'{"blink": 3}', "contentType": "application/json"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )["commandArn"]
    # Deleting the command removes its executions too.
    ctx.on_cleanup(lambda: iot.delete_command(commandId=command_id))

    _until(
        lambda: plane.get_pending_job_executions(thingName=device),
        lambda answer: answer.get("queuedJobs", []) == [],
        "the Data-ATS host answering an empty queue for the new thing",
    )
    token = ctx.unique_name("sim2real-tok-")
    original = plane.start_command_execution(
        targetArn=device_arn, commandArn=command_arn, clientToken=token,
        executionTimeoutSeconds=600,
    )["executionId"]

    code, status, message = _refusal(
        lambda: plane.start_command_execution(
            targetArn=device_arn, commandArn=command_arn, clientToken=token,
            executionTimeoutSeconds=601,
        )
    )
    assert (code, status, message) == ("ConflictException", 409, _TOKEN_CONFLICT), (
        f"the same token with a changed timeout must be refused 409 ConflictException "
        f"{_TOKEN_CONFLICT!r}; got {(code, status, message)!r}"
    )

    replay = plane.start_command_execution(
        targetArn=device_arn, commandArn=command_arn, clientToken=token,
        executionTimeoutSeconds=600,
    )["executionId"]
    assert replay == original, (
        f"replaying the original request must return its executionId; got a different id "
        f"({len(replay)} chars) instead"
    )

    listed = _until(
        lambda: _executions(iot, command_arn),
        lambda rows: [r["executionId"] for r in rows] == [original],
        "exactly the original execution listed for the command",
    )
    assert listed[0]["targetArn"] == device_arn, (
        f"the one execution must target the thing it was started on, got {listed[0]['targetArn']!r}"
    )

    record = iot.get_command_execution(executionId=original, targetArn=device_arn)
    assert record.get("executionTimeoutSeconds") == 600, (
        f"the refused request must not have changed the timeout; GetCommandExecution reports "
        f"{record.get('executionTimeoutSeconds')!r}, expected 600"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
