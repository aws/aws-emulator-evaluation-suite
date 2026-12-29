"""start-live-tail-log-group-arn-outside-region-or-partition-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-live-tail-log-group-arn-outside-region-or-partition-rejected"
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


def _refused(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the refusal ``fn`` raises; an opened session fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    stream = answer.get("responseStream")
    if stream is not None:
        stream.close()
    raise AssertionError("StartLiveTail opened a session for a log group ARN outside the endpoint")


def _opening_event(stream) -> dict:
    """The first event of a Live Tail session; the stream is closed once it is read."""
    try:
        for event in stream:
            return event
    finally:
        stream.close()
    raise AssertionError("the Live Tail session closed without an opening event")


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
    """A Live Tail session tails only log groups of the endpoint's own Region and partition: the
    same group's ARN rewritten to another Region or partition is refused with InvalidParameterException
    naming the Region or partition it must have, while the true ARN opens a session.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_StartLiveTail.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-ltscope-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))

    matches = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
               if g["logGroupName"] == group]
    assert len(matches) == 1, f"DescribeLogGroups returned {len(matches)} entries for the new group"
    true_arn = matches[0]["logGroupArn"]
    form = re.fullmatch(
        rf"arn:(aws[a-z-]*):logs:{re.escape(ctx.region)}:{ctx.account}:log-group:{re.escape(group)}",
        true_arn,
    )
    assert form, f"logGroupArn does not have the log-group ARN form ({len(true_arn)} chars)"
    partition = form.group(1)

    opening = _opening_event(_session_on(logs, true_arn))
    assert "sessionStart" in opening, f"the session on the true ARN opened with {sorted(opening)!r}"
    assert opening["sessionStart"].get("logGroupIdentifiers") == [true_arn], (
        "the session on the true ARN did not echo exactly that ARN"
    )

    # Any Region other than the endpoint's; the ARN names this check's own group, which exists only here.
    elsewhere = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    other_region_arn = f"arn:{partition}:logs:{elsewhere}:{ctx.account}:log-group:{group}"
    cross_region = _refused(lambda: logs.start_live_tail(logGroupIdentifiers=[other_region_arn]))
    assert cross_region == (
        "InvalidParameterException",
        f"Invalid LogGroup ARN. Cross-region requests are not supported. Region must be: {ctx.region}",
        400,
    ), f"the group's ARN in {elsewhere} drew {cross_region!r}"

    foreign_partition = "aws-cn" if partition != "aws-cn" else "aws"
    other_partition_arn = f"arn:{foreign_partition}:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    cross_partition = _refused(lambda: logs.start_live_tail(logGroupIdentifiers=[other_partition_arn]))
    assert cross_partition == (
        "InvalidParameterException",
        f"Invalid LogGroup ARN. Expected partition: {partition}",
        400,
    ), f"the group's ARN in partition {foreign_partition} drew {cross_partition!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
