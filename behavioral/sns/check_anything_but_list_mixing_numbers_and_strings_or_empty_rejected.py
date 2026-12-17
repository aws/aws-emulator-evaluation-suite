"""anything-but-list-mixing-numbers-and-strings-or-empty-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "anything-but-list-mixing-numbers-and-strings-or-empty-rejected"
GROUP = "message-filtering"
SERVICES = ["sns", "sqs"]

_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_SUB_GONE = ("NotFound",)
_MIXED_REASON = ("Inside anything but list, either all values are number or string, "
                 "mixed type is not supported")


def _flat(policy):
    return json.dumps(policy, separators=(",", ":"))


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """The (Code, Message) ``fn()`` is refused with; an accepted call fails the check."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {accepted!r}")


def _read_policy(sns, sub):
    return json.loads(sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]["FilterPolicy"])


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An anything-but list must hold only numbers or only strings: a mixed list and an empty
    list are refused and leave the stored policy as it was, while each single-type list is stored.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/numeric-value-matching.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic = sns.create_topic(Name=ctx.unique_name("sim2real-sns-abmix-"),
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(lambda t=topic: sns.delete_topic(TopicArn=t))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-sns-abmix-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_QUEUE_GONE))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), *_SUB_GONE))

    def put(policy):
        sns.set_subscription_attributes(SubscriptionArn=sub, AttributeName="FilterPolicy",
                                        AttributeValue=_flat(policy))

    # Legal neighbours: an all-string list, then an all-number list, each stored as given.
    strings = {"tier": [{"anything-but": ["gold", "silver"]}]}
    put(strings)
    assert _read_policy(sns, sub) == strings, f"the all-string list read back as {_read_policy(sns, sub)!r}"
    numbers = {"tier": [{"anything-but": [100, 500]}]}
    put(numbers)
    assert _read_policy(sns, sub) == numbers, f"the all-number list read back as {_read_policy(sns, sub)!r}"

    cases = {
        "mixed": ({"tier": [{"anything-but": [100, "gold"]}]}, 38),
        "empty": ({"tier": [{"anything-but": []}]}, 28),
    }
    for label, (policy, column) in cases.items():
        expected = ("InvalidParameter",
                    f"Invalid parameter: FilterPolicy: {_MIXED_REASON}\n"
                    f" at [Source: (String)\"{_flat(policy)}\"; line: 1, column: {column}]")
        got = _refused(lambda p=policy: put(p))
        assert got == expected, f"the {label} anything-but list: expected {expected!r}, got {got!r}"
        assert _read_policy(sns, sub) == numbers, (
            f"the refused {label} list changed the stored policy to {_read_policy(sns, sub)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
