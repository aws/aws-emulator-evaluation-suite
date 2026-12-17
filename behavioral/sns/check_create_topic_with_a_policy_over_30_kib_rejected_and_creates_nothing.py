"""create-topic-with-a-policy-over-30-kib-rejected-and-creates-nothing."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-topic-with-a-policy-over-30-kib-rejected-and-creates-nothing"
GROUP = "topic-access-policy"
SERVICES = ["sns"]

ACCEPTED_BYTES = 30 * 1024
REFUSED_BYTES = ACCEPTED_BYTES + 1
PAD = 400


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; returning normally is a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _sized_policy(topic_arn: str, size: int) -> str:
    """A compact one-statement Deny policy of exactly ``size`` UTF-8 bytes.

    The bulk is a list of principal-tag values, kept above one item so it is stored as a list.
    """
    stages: list[str] = []
    doc = {
        "Version": "2012-10-17",
        "Id": "SizedCreatePolicy",
        "Statement": [
            {
                "Sid": "NoSubscribeFromStages",
                "Effect": "Deny",
                "Principal": {"AWS": "*"},
                "Action": "sns:Subscribe",
                "Resource": topic_arn,
                "Condition": {"StringEquals": {"aws:PrincipalTag/stage": stages}},
            }
        ],
    }

    def length() -> int:
        return len(json.dumps(doc, separators=(",", ":")).encode())

    while size - length() >= 2 * PAD:
        stages.append("x" * PAD)
    stages[-1] += "x" * (size - length())
    text = json.dumps(doc, separators=(",", ":"))
    assert len(text.encode()) == size, f"padding built {len(text.encode())} bytes, wanted {size}"
    return text


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTopic given a one-statement Deny policy for Principal * one byte over 30 KiB is
    refused as too large and creates no topic, while the same name with that policy shape at
    exactly 30 KiB creates the topic holding it byte for byte.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-access-policy-language-api-permissions-reference.html
    """
    sns = ctx.client("sns")

    # A plain topic first, so the refused topic's ARN can be named in its own policy.
    anchor = ctx.unique_name("sim2real-sns-cpol-anchor-")
    anchor_arn = sns.create_topic(Name=anchor, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=anchor_arn: sns.delete_topic(TopicArn=a), "NotFound"))
    prefix = anchor_arn.rsplit(":", 1)[0]

    refused_name = ctx.unique_name("sim2real-sns-cpol-big-")
    refused_arn = f"{prefix}:{refused_name}"
    ctx.on_cleanup(_teardown(lambda a=refused_arn: sns.delete_topic(TopicArn=a), "NotFound"))

    got = _refused(
        lambda: sns.create_topic(
            Name=refused_name,
            Attributes={"Policy": _sized_policy(refused_arn, REFUSED_BYTES)},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    )
    assert got == ("InvalidParameter", "Invalid parameter: Attributes Reason: Policy is too large"), (
        f"CreateTopic with a {REFUSED_BYTES}-byte policy gave {got!r}"
    )
    absent = _refused(lambda: sns.get_topic_attributes(TopicArn=refused_arn))
    assert absent == ("NotFound", "Topic does not exist"), (
        f"after the refused CreateTopic, reading its topic gave {absent!r}"
    )

    sent = _sized_policy(refused_arn, ACCEPTED_BYTES)
    made = sns.create_topic(
        Name=refused_name, Attributes={"Policy": sent}, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    assert made == refused_arn, f"the accepted CreateTopic answered a different ARN ({len(made)} chars)"
    kept = sns.get_topic_attributes(TopicArn=made)["Attributes"]["Policy"]
    assert kept == sent, (
        f"the {ACCEPTED_BYTES}-byte policy was stored as a different document of "
        f"{len(kept.encode())} bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
