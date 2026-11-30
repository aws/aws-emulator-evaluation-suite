"""topic-with-an-active-archive-policy-cannot-be-deleted."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-with-an-active-archive-policy-cannot-be-deleted"
GROUP = "archive-replay"
SERVICES = ['sns']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteTopic refuses a FIFO topic whose archive policy is active and the topic stays
    readable; once the policy is cleared with {} the same DeleteTopic succeeds.
    """
    sns = ctx.client("sns")
    topic = _create_topic(ctx, "sim2real-behav-sns-archdel-", fifo=True,
                          attributes={"ArchivePolicy": json.dumps({"MessageRetentionPeriod": "2"})})
    sns.publish(TopicArn=topic, Message="kept", MessageGroupId="g", MessageDeduplicationId="d1")

    code, _ = _error(lambda: sns.delete_topic(TopicArn=topic))
    assert code == "InvalidState", f"DeleteTopic of an archiving topic gave {code!r}, expected InvalidState"
    policy = json.loads(sns.get_topic_attributes(TopicArn=topic)["Attributes"]["ArchivePolicy"])
    assert policy == {"MessageRetentionPeriod": "2"}, f"the refused delete changed the archive policy to {policy!r}"

    sns.set_topic_attributes(TopicArn=topic, AttributeName="ArchivePolicy", AttributeValue="{}")
    sns.delete_topic(TopicArn=topic)
    code, message = _error(lambda: sns.get_topic_attributes(TopicArn=topic))
    assert (code, message) == ("NotFound", "Topic does not exist"), (
        f"after clearing the policy DeleteTopic must remove the topic; got {code!r} {message!r}")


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


def _error(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _create_topic(ctx, prefix: str, *, fifo: bool = False, attributes: dict | None = None) -> str:
    """Create a tagged topic and register its delete (an archive policy is cleared first)."""
    sns = ctx.client("sns")
    name = ctx.unique_name(prefix) + (".fifo" if fifo else "")
    attrs = dict(attributes or {})
    if fifo:
        attrs["FifoTopic"] = "true"
    arn = sns.create_topic(Name=name, Attributes=attrs,
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]

    def _delete(a=arn) -> None:
        if "ArchivePolicy" in attrs:
            _teardown(lambda: sns.set_topic_attributes(
                TopicArn=a, AttributeName="ArchivePolicy", AttributeValue="{}"), "NotFound")()
        _teardown(lambda: sns.delete_topic(TopicArn=a), "NotFound")()

    ctx.on_cleanup(_delete)
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
