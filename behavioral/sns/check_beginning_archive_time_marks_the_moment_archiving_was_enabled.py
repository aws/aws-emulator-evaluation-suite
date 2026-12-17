"""beginning-archive-time-marks-the-moment-archiving-was-enabled."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "beginning-archive-time-marks-the-moment-archiving-was-enabled"
GROUP = "archive-replay"
SERVICES = ["sns"]

# Allowance for the difference between this runner's clock and the service's clock.
_CLOCK_SLACK = timedelta(seconds=120)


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


def _archive_view(sns, arn: str) -> tuple[str | None, str | None]:
    """The topic's (ArchivePolicy, BeginningArchiveTime) as GetTopicAttributes reports them."""
    attrs = sns.get_topic_attributes(TopicArn=arn)["Attributes"]
    return attrs.get("ArchivePolicy"), attrs.get("BeginningArchiveTime")


def _await_beginning(sns, arn: str, *, budget_s: float = 60.0) -> str:
    """Poll until the topic reports a BeginningArchiveTime; raise when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        _, beginning = _archive_view(sns, arn)
        if beginning:
            return beginning
        if time.monotonic() > deadline:
            raise AssertionError(f"no BeginningArchiveTime within {budget_s}s of enabling the archive")
        time.sleep(1)


def _instant(stamp: str) -> datetime:
    """Parse an ISO 8601 UTC timestamp such as 2024-01-01T00:00:00.000Z."""
    parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    assert parsed.tzinfo is not None, f"BeginningArchiveTime {stamp!r} carries no time zone"
    return parsed


def _enable(sns, arn: str, days: str) -> tuple[datetime, datetime]:
    """Set the archive retention to ``days`` and return the clock just before and after the call."""
    before = datetime.now(timezone.utc)
    sns.set_topic_attributes(TopicArn=arn, AttributeName="ArchivePolicy",
                             AttributeValue=json.dumps({"MessageRetentionPeriod": days}))
    return before, datetime.now(timezone.utc)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A FIFO topic reports BeginningArchiveTime only while archiving: it is the instant the policy
    was enabled, survives a retention change, goes with the cleared policy, and moves on re-enabling.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/message-archiving-and-replay-topic-owner.html
    """
    sns = ctx.client("sns")
    name = ctx.unique_name("sim2real-behav-sns-archstart-") + ".fifo"
    arn = sns.create_topic(Name=name, Attributes={"FifoTopic": "true"},
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]

    def _delete(a: str = arn) -> None:
        # A topic whose archive policy is active refuses DeleteTopic, so the policy goes first.
        _teardown(lambda: sns.set_topic_attributes(
            TopicArn=a, AttributeName="ArchivePolicy", AttributeValue="{}"), "NotFound")()
        _teardown(lambda: sns.delete_topic(TopicArn=a), "NotFound")()

    ctx.on_cleanup(_delete)

    assert _archive_view(sns, arn) == (None, None), (
        f"a FIFO topic created without an archive policy reports {_archive_view(sns, arn)!r}")

    before, after = _enable(sns, arn, "1")
    first = _await_beginning(sns, arn)
    started = _instant(first)
    assert before - _CLOCK_SLACK <= started <= after + _CLOCK_SLACK, (
        f"BeginningArchiveTime {first!r} is not the moment archiving was enabled "
        f"(the enabling call ran between {before.isoformat()} and {after.isoformat()})")
    assert _archive_view(sns, arn) == (json.dumps({"MessageRetentionPeriod": "1"}), first), (
        f"a second read changed the archive view to {_archive_view(sns, arn)!r}")

    _enable(sns, arn, "3")
    assert _archive_view(sns, arn) == (json.dumps({"MessageRetentionPeriod": "3"}), first), (
        f"changing the retention period gave {_archive_view(sns, arn)!r}; the archive start "
        f"must stay {first!r}")

    sns.set_topic_attributes(TopicArn=arn, AttributeName="ArchivePolicy", AttributeValue="{}")
    assert _archive_view(sns, arn) == (None, None), (
        f"clearing the archive policy with {{}} left {_archive_view(sns, arn)!r}")

    _enable(sns, arn, "1")
    second = _await_beginning(sns, arn)
    assert _instant(second) > started, (
        f"re-enabling a cleared archive must start a new archive after {first!r}, got {second!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
