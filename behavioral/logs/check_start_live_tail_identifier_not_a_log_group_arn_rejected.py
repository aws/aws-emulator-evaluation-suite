"""start-live-tail-identifier-not-a-log-group-arn-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-live-tail-identifier-not-a-log-group-arn-rejected"
GROUP = "live-tail"
SERVICES = ["logs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every code but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the refusal ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    stream = answer.get("responseStream")
    if stream is not None:
        stream.close()
    raise AssertionError("StartLiveTail opened a session for an identifier it should refuse")


def _first_event(stream) -> dict:
    """The first event a Live Tail session sends, with the stream closed afterwards."""
    try:
        for event in stream:
            return event
    finally:
        stream.close()
    raise AssertionError("the Live Tail session ended before sending any event")


def _session_on(logs, arn: str):
    """The response stream of a session on ``arn``, retrying while a new group is not yet visible."""
    for attempt in range(6):
        try:
            return logs.start_live_tail(logGroupIdentifiers=[arn])["responseStream"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 5:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c6", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartLiveTail takes log groups only as log-group ARNs: a bare group name and a logs ARN of
    another resource type are refused with InvalidParameterException, while the group's own ARN
    opens a session that echoes it.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_StartLiveTail.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-ltarn-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))

    listed = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
              if g["logGroupName"] == group]
    assert len(listed) == 1, f"DescribeLogGroups listed {len(listed)} groups named after the new group"
    group_arn = listed[0]["logGroupArn"]
    shape = re.fullmatch(
        rf"arn:(aws[a-z-]*):logs:{re.escape(ctx.region)}:{ctx.account}:log-group:{re.escape(group)}",
        group_arn,
    )
    assert shape, f"logGroupArn has an unexpected form ({len(group_arn)} chars)"
    partition = shape.group(1)

    first = _first_event(_session_on(logs, group_arn))
    assert "sessionStart" in first, f"the control session's first event was {sorted(first)!r}"
    echoed = first["sessionStart"].get("logGroupIdentifiers")
    assert echoed == [group_arn], f"sessionStart echoed {len(echoed or [])} identifier(s), not the group ARN"

    by_name = _refusal(lambda: logs.start_live_tail(logGroupIdentifiers=[group]))
    assert by_name == ("InvalidParameterException", "Could not parse LogGroup as a valid ARN.", 400), (
        f"a bare log group name drew {by_name!r}"
    )

    destination_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:destination:{group}"
    by_other_type = _refusal(lambda: logs.start_live_tail(logGroupIdentifiers=[destination_arn]))
    assert by_other_type == (
        "InvalidParameterException",
        f"Failed to extract log group name from arn: {destination_arn}",
        400,
    ), (
        f"a destination ARN drew {by_other_type[0]!r} (HTTP {by_other_type[2]}), message naming the ARN: "
        f"{destination_arn in by_other_type[1]}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
