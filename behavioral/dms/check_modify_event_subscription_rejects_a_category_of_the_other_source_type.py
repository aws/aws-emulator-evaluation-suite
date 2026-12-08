"""modify-event-subscription-rejects-a-category-of-the-other-source-type."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-event-subscription-rejects-a-category-of-the-other-source-type"
GROUP = "event-subscriptions"
SERVICES = ["dms", "sns"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _active(ctx, dms, name: str) -> dict:
    """The subscription once its status reads active again."""
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 90.0)
    while True:
        sub = dms.describe_event_subscriptions(SubscriptionName=name)["EventSubscriptionsList"][0]
        if sub["Status"] == "active":
            return sub
        if time.monotonic() > deadline:
            raise AssertionError(f"subscription status stayed {sub['Status']!r}, never 'active'")
        time.sleep(2)


def _remove(ctx, dms, name: str) -> None:
    """Delete the subscription, then poll until it can no longer be read."""
    try:
        dms.delete_event_subscription(SubscriptionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundFault":
            raise
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 30.0)
    while True:
        try:
            dms.describe_event_subscriptions(SubscriptionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundFault":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"event subscription {name} was still readable after deletion")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Changing a task subscription to a category listed only for replication instances is
    refused and leaves its stored categories alone; a category listed for tasks is then accepted.
    """
    dms = ctx.client("dms")
    sns = ctx.client("sns")
    label = [{"Key": "sim2real", "Value": CHECK}]

    groups = dms.describe_event_categories()["EventCategoryGroupList"]
    listed = {g["SourceType"]: set(g["EventCategories"]) for g in groups}
    task_only = sorted(listed["replication-task"])
    foreign = sorted(listed["replication-instance"] - listed["replication-task"])
    assert len(task_only) >= 2, f"replication-task lists {task_only!r}, need two categories"
    assert foreign, f"no category is listed for instances but not tasks: {sorted(listed.items())!r}"
    first, second, refused = task_only[0], task_only[1], foreign[0]

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-behav-dms-mod-"), Tags=label)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda arn=topic: sns.delete_topic(TopicArn=arn), "NotFound"))

    name = ctx.unique_name("sim2real-behav-dms-mod-")
    dms.create_event_subscription(
        SubscriptionName=name, SnsTopicArn=topic, SourceType="replication-task",
        EventCategories=[first], Enabled=False, Tags=label,
    )
    ctx.on_cleanup(lambda n=name: _remove(ctx, dms, n))
    before = _active(ctx, dms, name)
    assert before["EventCategoriesList"] == [first], (
        f"created subscription stored {before['EventCategoriesList']!r}, expected {[first]!r}"
    )

    got = _refusal(lambda: dms.modify_event_subscription(
        SubscriptionName=name, SourceType="replication-task", EventCategories=[refused]))
    assert got == (
        "ResourceNotFoundFault", f"Category : {refused} not found for source type replication-task"
    ), f"modifying to the instance-only category {refused!r} gave {got!r}"

    unchanged = _active(ctx, dms, name)
    assert unchanged["EventCategoriesList"] == [first], (
        f"after the refused change the subscription stored {unchanged['EventCategoriesList']!r}, "
        f"expected it to keep {[first]!r}"
    )

    dms.modify_event_subscription(
        SubscriptionName=name, SourceType="replication-task", EventCategories=[second])
    after = _active(ctx, dms, name)
    assert after["EventCategoriesList"] == [second], (
        f"after changing to the task category {second!r} the subscription stored "
        f"{after['EventCategoriesList']!r}"
    )
    assert after["SourceType"] == "replication-task", f"source type became {after['SourceType']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
