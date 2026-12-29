"""create-topic-content-based-deduplication-value-other-than-true-or-false-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-topic-content-based-deduplication-value-other-than-true-or-false-rejected"
GROUP = "fifo"
SERVICES = ["sns"]

_BAD = "yes"


def _gone_ok(undo):
    """Cleanup that treats only a missing topic as already deleted."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFound":
                raise

    return _do


def _refused(call):
    """(code, message) of the refusal ``call`` raises; a success fails the check outright."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _topic_arn(ctx, arn, name: str) -> str:
    """Assert ``arn`` is the SNS topic ARN for ``name`` in this account and Region; return its partition."""
    m = re.fullmatch(rf"arn:(aws[a-z-]*):sns:{re.escape(ctx.region)}:{re.escape(str(ctx.account))}:{re.escape(name)}", str(arn))
    assert m, f"TopicArn {arn!r} is not the SNS ARN of topic {name!r} in {ctx.region}"
    return m.group(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTopic of a FIFO topic with ContentBasedDeduplication set to a word other than true or
    false is refused with InvalidParameter and creates nothing; the same name with true succeeds.
    """
    sns = ctx.client("sns")
    label = [{"Key": "sim2real", "Value": CHECK}]
    name = ctx.unique_name("sim2real-cbd-val-") + ".fifo"

    probe_name = ctx.unique_name("sim2real-cbd-ref-") + ".fifo"
    probe_arn = sns.create_topic(Name=probe_name, Attributes={"FifoTopic": "true"}, Tags=label)["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda a=probe_arn: sns.delete_topic(TopicArn=a)))
    partition = _topic_arn(ctx, probe_arn, probe_name)
    arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{name}"
    # Registered before the refused call so an unexpected success cannot leak the topic.
    ctx.on_cleanup(_gone_ok(lambda a=arn: sns.delete_topic(TopicArn=a)))

    got = _refused(lambda: sns.create_topic(
        Name=name, Attributes={"FifoTopic": "true", "ContentBasedDeduplication": _BAD}, Tags=label,
    ))
    want = ("InvalidParameter", f"Invalid parameter: Attributes Reason: ContentBasedDeduplication: Invalid value [{_BAD}]. Must be true or false.")
    assert got == want, f"refusal was {got!r}, expected {want!r}"

    absent = _refused(lambda: sns.get_topic_attributes(TopicArn=arn))
    assert absent == ("NotFound", "Topic does not exist"), (
        f"reading the refused topic gave {absent!r}; it must not exist"
    )

    made = sns.create_topic(
        Name=name, Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "true"}, Tags=label,
    )["TopicArn"]
    _topic_arn(ctx, made, name)
    assert made == arn, f"the accepted CreateTopic returned {made!r}, expected {arn!r}"
    stored = sns.get_topic_attributes(TopicArn=made)["Attributes"].get("ContentBasedDeduplication")
    assert stored == "true", f"the accepted topic reads ContentBasedDeduplication={stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
