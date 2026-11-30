"""put-log-events-signed-by-unknown-key-rejected-and-writes-nothing."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-log-events-signed-by-unknown-key-rejected-and-writes-nothing"
GROUP = "error-semantics"
SERVICES = ["logs"]

_UNKNOWN_KEY_MESSAGE = "The security token included in the request is invalid."


def _refusal(fn) -> tuple[str, str, int]:
    """Code, message and HTTP status of the refusal ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err.get("Code", ""), err.get("Message", ""), status
    raise AssertionError(f"expected the write to be refused, but it was accepted: {result!r}")


def _drop_group(logs, name: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _stream_messages(logs, group: str, stream: str, want: int, budget_s: float) -> list[str]:
    """Every message in the stream, oldest first, once at least ``want`` are readable."""
    deadline = time.monotonic() + budget_s
    while True:
        seen: list[str] = []
        token = None
        while True:
            kw = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
            if token:
                kw["nextToken"] = token
            page = logs.get_log_events(**kw)
            seen.extend(e["message"] for e in page["events"])
            if not page["events"] or page.get("nextForwardToken") == token:
                break
            token = page["nextForwardToken"]
        if len(seen) >= want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PutLogEvents call signed with an access key AWS has no record of is refused with
    UnrecognizedClientException before the log group is looked up, and stores nothing: the same
    event sent with valid credentials afterwards is the only copy the stream holds.
    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/CommonErrors.html
    """
    logs = ctx.client("logs")
    unknown = ctx.client(
        "logs",
        creds={
            "aws_access_key_id": "AKID" + uuid.uuid4().hex[:16].upper(),
            "aws_secret_access_key": uuid.uuid4().hex + uuid.uuid4().hex[:8],
        },
    )
    group = ctx.unique_name("sim2real-logs-unkey-")
    stream = "ingest"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    now = int(time.time() * 1000)
    control = f"control {uuid.uuid4().hex}"
    accepted = logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": now, "message": control}],
    )
    assert "rejectedLogEventsInfo" not in accepted, (
        f"the control event was partly rejected: {accepted.get('rejectedLogEventsInfo')!r}"
    )

    probe = f"probe {uuid.uuid4().hex}"
    event = [{"timestamp": now + 1, "message": probe}]
    got = _refusal(lambda: unknown.put_log_events(
        logGroupName=group, logStreamName=stream, logEvents=event,
    ))
    assert got == ("UnrecognizedClientException", _UNKNOWN_KEY_MESSAGE, 400), (
        f"a write signed by an unknown key answered {got!r}, expected "
        f"('UnrecognizedClientException', {_UNKNOWN_KEY_MESSAGE!r}, 400)"
    )

    missing = ctx.unique_name("sim2real-logs-nogroup-")
    got = _refusal(lambda: unknown.put_log_events(
        logGroupName=missing, logStreamName=stream, logEvents=event,
    ))
    assert got == ("UnrecognizedClientException", _UNKNOWN_KEY_MESSAGE, 400), (
        f"an unknown key writing to a log group that does not exist answered {got!r}; the "
        "credentials are refused before the group is resolved"
    )

    accepted = logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=event)
    assert "rejectedLogEventsInfo" not in accepted, (
        f"the resent event was partly rejected: {accepted.get('rejectedLogEventsInfo')!r}"
    )

    left = ctx.time_left()
    budget_s = 120.0 if left is None else max(10.0, min(120.0, left - 30.0))
    messages = _stream_messages(logs, group, stream, want=2, budget_s=budget_s)
    assert messages == [control, probe], (
        f"the stream holds {len(messages)} event(s) {messages!r}; expected the control event and "
        "exactly one copy of the probe, the one sent with valid credentials"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
