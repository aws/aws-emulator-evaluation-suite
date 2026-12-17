"""delete-topic-malformed-arn-rejected-while-a-never-created-topic-arn-is-accepted."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-topic-malformed-arn-rejected-while-a-never-created-topic-arn-is-accepted"
GROUP = "topic-deletion"
SERVICES = ["sns"]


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


def _failure(fn):
    """``(code, message)`` of the refusal ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {out!r}")


def _listed(sns, arn: str) -> bool:
    pages = sns.get_paginator("list_topics").paginate()
    return any(t["TopicArn"] == arn for page in pages for t in page["Topics"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteTopic refuses a TopicArn that is not an ARN and leaves the caller's topic in place,
    but answers success for a well-formed ARN naming a topic that never existed, creating nothing.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_DeleteTopic.html
    """
    sns = ctx.client("sns")
    kept = sns.create_topic(Name=ctx.unique_name("sim2real-sns-delarn-"),
                            Tags=[{"Key": "sim2real", "Value": "delete-topic-arn"}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=kept), "NotFound"))

    code, message = _failure(lambda: sns.delete_topic(TopicArn="sim2real-not-an-arn"))
    assert (code, message) == (
        "InvalidParameter", "Invalid parameter: TopicArn Reason: An ARN must have at least 6 elements, not 1"
    ), f"DeleteTopic of a malformed TopicArn gave {code!r}: {message!r}"
    assert sns.get_topic_attributes(TopicArn=kept)["Attributes"]["TopicArn"] == kept, (
        "the caller's topic changed after the refused delete"
    )

    # The never-created topic shares the kept topic's partition, Region and account.
    absent = kept.rsplit(":", 1)[0] + ":" + ctx.unique_name("sim2real-sns-never-")
    status = sns.delete_topic(TopicArn=absent)["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"DeleteTopic of a never-created topic answered HTTP {status!r}"
    code, message = _failure(lambda: sns.get_topic_attributes(TopicArn=absent))
    assert (code, message) == ("NotFound", "Topic does not exist"), (
        f"reading the never-created topic after its delete gave {code!r}: {message!r}"
    )
    assert not _listed(sns, absent), "deleting a never-created topic made it appear in ListTopics"

    sns.delete_topic(TopicArn=kept)
    code, message = _failure(lambda: sns.get_topic_attributes(TopicArn=kept))
    assert (code, message) == ("NotFound", "Topic does not exist"), (
        f"reading the deleted topic gave {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
