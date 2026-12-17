"""topic-name-length-limit-counts-the-fifo-suffix-256-accepted-257-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-name-length-limit-counts-the-fifo-suffix-256-accepted-257-rejected"
GROUP = "validation"
SERVICES = ["sns"]

# Every character class the name grammar admits: upper, lower, digit, underscore, hyphen.
_FILL = "Zq7_-"


def _padded(stem: str, total: int, suffix: str = "") -> str:
    """``stem`` padded with ``_FILL`` so that stem + padding + ``suffix`` is ``total`` long."""
    need = total - len(stem) - len(suffix)
    pad = (_FILL * (need // len(_FILL) + 1))[:need]
    return stem + pad + suffix


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _own_topic_names(sns, stem: str) -> set[str]:
    names = set()
    for page in sns.get_paginator("list_topics").paginate():
        for t in page["Topics"]:
            name = t["TopicArn"].split(":", 5)[-1]
            if name.startswith(stem):
                names.add(name)
    return names


def _drop_topic(sns, arn: str):
    def undo() -> None:
        try:
            sns.delete_topic(TopicArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFound":
                raise
    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A topic name may be 256 characters and not 257, and a FIFO topic's .fifo suffix counts
    toward those 256, for standard and FIFO topics alike; a refused name creates no topic.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_CreateTopic.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/fifo-topic-code-examples.html
    """
    sns = ctx.client("sns")
    stem = ctx.unique_name("sim2real-nlen-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    prefix = f"arn:aws:sns:{ctx.region}:{ctx.account}:"

    std_max = _padded(stem + "s", 256)
    fifo_max = _padded(stem + "f", 256, ".fifo")
    std_over = _padded(stem + "t", 257)
    fifo_over = _padded(stem + "g", 257, ".fifo")
    assert [len(n) for n in (std_max, fifo_max, std_over, fifo_over)] == [256, 256, 257, 257]

    std_arn = sns.create_topic(Name=std_max, Tags=tag)["TopicArn"]
    ctx.on_cleanup(_drop_topic(sns, std_arn))
    assert std_arn == prefix + std_max, (
        f"a 256-character name yielded an ARN of {len(std_arn)} characters not ending in it")
    published = sns.publish(TopicArn=std_arn, Message="name-at-limit")
    message_id = published.get("MessageId", "")
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", message_id), (
        f"publish to the 256-character topic gave a MessageId of {len(message_id)} characters, "
        "not a lowercase UUID")

    fifo_arn = sns.create_topic(
        Name=fifo_max, Attributes={"FifoTopic": "true"}, Tags=tag)["TopicArn"]
    ctx.on_cleanup(_drop_topic(sns, fifo_arn))
    assert fifo_arn == prefix + fifo_max, (
        "a 256-character FIFO name (suffix included) yielded an ARN not ending in that name")
    fifo_attrs = sns.get_topic_attributes(TopicArn=fifo_arn)["Attributes"]
    assert fifo_attrs.get("FifoTopic") == "true", (
        f"the 256-character FIFO topic reads FifoTopic={fifo_attrs.get('FifoTopic')!r}")

    expected = ("InvalidParameter", "Invalid parameter: Topic Name")
    got = _refusal(lambda: sns.create_topic(Name=std_over, Tags=tag))
    assert got == expected, f"a 257-character standard name: expected {expected!r}, got {got!r}"
    got = _refusal(lambda: sns.create_topic(
        Name=fifo_over, Attributes={"FifoTopic": "true"}, Tags=tag))
    assert got == expected, (
        f"a 257-character FIFO name (251 + 1 + .fifo): expected {expected!r}, got {got!r}")

    # The listing may trail the creates; read until both accepted topics are listed.
    for _ in range(20):
        names = _own_topic_names(sns, stem)
        if {std_max, fifo_max} <= names:
            break
        time.sleep(1)
    assert names == {std_max, fifo_max}, (
        f"ListTopics holds {len(names)} topic(s) of this check with lengths "
        f"{sorted(len(n) for n in names)!r}; expected exactly the two 256-character names")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
