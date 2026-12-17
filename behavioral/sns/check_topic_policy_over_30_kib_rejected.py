"""topic-policy-over-30-kib-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-policy-over-30-kib-rejected"
GROUP = "topic-access-policy"
SERVICES = ["sns"]

POLICY_BYTES = 30 * 1024
CHUNK = 512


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


def _policy_of(topic_arn: str, size: int) -> str:
    """A compact one-statement Deny policy of exactly ``size`` UTF-8 bytes.

    The bulk is a list of principal-tag values, so the statement only denies tagged callers.
    """
    releases: list[str] = []
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyPublishFromReleases",
                "Effect": "Deny",
                "Principal": {"AWS": "*"},
                "Action": "sns:Publish",
                "Resource": topic_arn,
                "Condition": {"StringEquals": {"aws:PrincipalTag/release": releases}},
            }
        ],
    }

    def length() -> int:
        return len(json.dumps(doc, separators=(",", ":")).encode())

    while size - length() >= 2 * CHUNK:
        releases.append("r" * CHUNK)
    releases[-1] += "r" * (size - length())
    text = json.dumps(doc, separators=(",", ":"))
    assert len(text.encode()) == size, f"padding built {len(text.encode())} bytes, wanted {size}"
    return text


def _stored(sns, topic_arn: str) -> str:
    return sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]["Policy"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SetTopicAttributes stores a one-statement Deny policy for Principal * of exactly 30 KiB
    byte for byte and refuses the same shape one byte larger as too large, leaving the stored
    policy in place.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-access-policy-language-api-permissions-reference.html
    """
    sns = ctx.client("sns")
    name = ctx.unique_name("sim2real-sns-polsize-")
    topic_arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=topic_arn: sns.delete_topic(TopicArn=a), "NotFound"))

    at_limit = _policy_of(topic_arn, POLICY_BYTES)
    sns.set_topic_attributes(TopicArn=topic_arn, AttributeName="Policy", AttributeValue=at_limit)
    kept = _stored(sns, topic_arn)
    assert kept == at_limit, (
        f"the {POLICY_BYTES}-byte policy was stored as different text of "
        f"{len(kept.encode())} bytes"
    )

    over = _policy_of(topic_arn, POLICY_BYTES + 1)
    got = _refused(
        lambda: sns.set_topic_attributes(TopicArn=topic_arn, AttributeName="Policy", AttributeValue=over)
    )
    assert got == ("InvalidParameter", "Invalid parameter: Policy is too large"), (
        f"a {POLICY_BYTES + 1}-byte policy gave {got!r}"
    )
    after = _stored(sns, topic_arn)
    assert after == kept, (
        f"the refused policy changed the stored one: {len(kept.encode())} bytes before, "
        f"{len(after.encode())} after"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
