"""topic-name-with-a-period-outside-the-fifo-suffix-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-name-with-a-period-outside-the-fifo-suffix-rejected"
GROUP = "topic-naming"
SERVICES = ["sns"]


def _topic_arn(ctx, response, name):
    """The TopicArn of a CreateTopic response, held to this account, Region and the name sent."""
    arn = response["TopicArn"]
    shape = rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{re.escape(ctx.account)}:{re.escape(name)}"
    assert re.fullmatch(shape, arn), f"CreateTopic {name!r} returned a TopicArn not of the form arn:*:sns:<region>:<account>:<name>"
    return arn


def _read_refused(sns, arn):
    """(code, message) GetTopicAttributes answers for ``arn``; a successful read raises."""
    try:
        sns.get_topic_attributes(TopicArn=arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("GetTopicAttributes read a topic under a name CreateTopic refused")


def _create_refused(ctx, sns, **request):
    """(code, message) of a CreateTopic refusal; a created topic is deleted at cleanup, then reported."""
    try:
        arn = sns.create_topic(**request)["TopicArn"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(_drop_topic(sns, arn))
    raise AssertionError(f"CreateTopic {request['Name']!r} was accepted where a refusal was expected")


def _drop_topic(sns, arn):
    def undo() -> None:
        try:
            sns.delete_topic(TopicArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFound":
                raise

    return undo


def _names_listed(sns, wanted):
    """Which of ``wanted`` ListTopics returns, read over every page."""
    seen = set()
    for page in sns.get_paginator("list_topics").paginate():
        for topic in page["Topics"]:
            name = topic["TopicArn"].rsplit(":", 1)[1]
            if name in wanted:
                seen.add(name)
    return seen


def _listing_settles(ctx, sns, wanted, expect):
    """Poll ListTopics until exactly ``expect`` of ``wanted`` is listed; a new topic may list late."""
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        seen = _names_listed(sns, wanted)
        if seen == expect:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"ListTopics shows {sorted(seen)!r} of ours, expected {sorted(expect)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A period is legal in a topic name only as the .fifo suffix: a standard name holding one, and
    a FIFO name with another period before the suffix, are refused with InvalidParameter.
    """
    sns = ctx.client("sns")
    label = [{"Key": "sim2real", "Value": CHECK}]
    stem = ctx.unique_name("sim2real-dot-")

    # Legal neighbours: an underscore where the period would go, for both topic types. The FIFO
    # one holds a period exactly once, as its .fifo suffix, which is the accepted boundary.
    std_name, fifo_name = f"{stem}_v2", f"{stem}_v2.fifo"
    assert "." not in std_name and fifo_name.count(".") == 1 and fifo_name.endswith(".fifo")
    std_made = sns.create_topic(Name=std_name, Tags=label)
    ctx.on_cleanup(_drop_topic(sns, std_made["TopicArn"]))
    std_ok = _topic_arn(ctx, std_made, std_name)
    fifo_made = sns.create_topic(Name=fifo_name, Attributes={"FifoTopic": "true"}, Tags=label)
    ctx.on_cleanup(_drop_topic(sns, fifo_made["TopicArn"]))
    fifo_ok = _topic_arn(ctx, fifo_made, fifo_name)
    partition = fifo_ok.split(":", 2)[1]

    std_bad = f"{stem}.v2"
    got = _create_refused(ctx, sns, Name=std_bad, Tags=label)
    expected = ("InvalidParameter", "Invalid parameter: Topic Name")
    assert got == expected, f"a standard name with a period: expected {expected!r}, got {got!r}"

    fifo_bad = f"{stem}.v2.fifo"
    got = _create_refused(ctx, sns, Name=fifo_bad, Attributes={"FifoTopic": "true"}, Tags=label)
    assert got == expected, f"a FIFO name with a period before .fifo: expected {expected!r}, got {got!r}"

    # A read cannot address a topic by a refused name: the name in the ARN fails the same rule.
    for bad in (std_bad, fifo_bad):
        read = _read_refused(sns, f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{bad}")
        assert read == expected, f"reading the refused name {bad!r}: expected {expected!r}, got {read!r}"

    _listing_settles(ctx, sns, {std_name, fifo_name, std_bad, fifo_bad}, {std_name, fifo_name})
    # The period-only-as-suffix name is a real FIFO topic, and the underscore name a standard one.
    fifo_attrs = sns.get_topic_attributes(TopicArn=fifo_ok)["Attributes"]
    assert fifo_attrs.get("FifoTopic") == "true", f"the FIFO neighbour reads FifoTopic {fifo_attrs.get('FifoTopic')!r}"
    std_attrs = sns.get_topic_attributes(TopicArn=std_ok)["Attributes"]
    assert "FifoTopic" not in std_attrs, f"the standard neighbour reads FifoTopic {std_attrs.get('FifoTopic')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
