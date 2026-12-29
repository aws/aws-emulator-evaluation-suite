"""untag-resource-with-a-system-tag-key-rejected-removes-no-key."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-with-a-system-tag-key-rejected-removes-no-key"
GROUP = "tagging"
SERVICES = ["ecr"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _tag_map(ecr, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"]}


def _tags_become(ecr, arn: str, want: dict, budget_s: float) -> dict:
    """Poll ListTagsForResource until it equals ``want``; raise with the last read on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _tag_map(ecr, arn)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"the repository's tags read {seen!r}, expected {want!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource naming an aws: key beside a caller key is refused InvalidTagParameterException
    and removes neither key; the same request without the aws: key removes the caller key alone.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_UntagResource.html
    """
    ecr = ctx.client("ecr")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    poll_s = max(5.0, min(60.0, left / 4))
    repo = ctx.unique_name("sim2real-untag-sys-").lower()
    start = {"sim2real": CHECK, "owner": "platform", "stage": "qa"}
    created = ecr.create_repository(
        repositoryName=repo, tags=[{"Key": k, "Value": v} for k, v in start.items()])["repository"]
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))
    arn = created["repositoryArn"]
    _tags_become(ecr, arn, start, poll_s)

    refused = _refusal(lambda: ecr.untag_resource(resourceArn=arn,
                                                  tagKeys=["owner", "aws:cloudformation:stack-name"]))
    assert refused == (
        "InvalidTagParameterException",
        "Caller is an end user and not allowed to mutate system tags",
    ), f"untagging an aws: key answered {refused!r}"
    after_refusal = _tag_map(ecr, arn)
    assert after_refusal == start, (
        f"the refused request still changed the tags to {after_refusal!r}, expected {start!r}"
    )

    ecr.untag_resource(resourceArn=arn, tagKeys=["owner"])
    _tags_become(ecr, arn, {"sim2real": CHECK, "stage": "qa"}, poll_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
