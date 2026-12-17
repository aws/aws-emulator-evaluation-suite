"""tag-resource-with-one-overlong-key-rejected-applies-no-pair."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-with-one-overlong-key-rejected-applies-no-pair"
GROUP = "tagging"
SERVICES = ["ecr"]


def _refusal(call):
    """(code, message) of the refused ``call``; a success raises, naming what came back."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {out!r}")


def _drop_repository(ecr, name):
    def undo():
        try:
            ecr.delete_repository(repositoryName=name, force=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
                raise

    return undo


def _tag_map(ecr, arn):
    return {t["Key"]: t["Value"] for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"]}


def _tags_become(ecr, arn, want, budget_s=30.0):
    """Poll ListTagsForResource until it equals ``want``; raise with the last read otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _tag_map(ecr, arn)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"tags on the repository are {seen!r}, expected {want!r}")
        time.sleep(1)


def _tags_hold(ecr, arn, want, window_s):
    """Re-read ListTagsForResource for ``window_s`` seconds; every read must equal ``want``."""
    deadline = time.monotonic() + window_s
    while True:
        seen = _tag_map(ecr, arn)
        assert seen == want, (
            f"the refused call changed the tags to {seen!r}; expected them to stay {want!r}"
        )
        if time.monotonic() > deadline:
            return
        time.sleep(1)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """TagResource takes several pairs in one call as a unit: one key past 128 characters refuses
    the call and applies none of its pairs; the same pairs with a 128-character key add, overwrite
    and allow an empty value, leaving unnamed tags untouched.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/adding-tags-repositories.html
    """
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-tagbatch-")

    repo = ecr.create_repository(
        repositoryName=name,
        tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "stage", "Value": "draft"}],
    )["repository"]
    ctx.on_cleanup(_drop_repository(ecr, name))
    arn = repo["repositoryArn"]
    before = {"sim2real": CHECK, "stage": "draft"}
    started = time.monotonic()
    _tags_become(ecr, arn, before)
    settle_s = max(10.0, 3 * (time.monotonic() - started))

    too_long = "k" * 129
    got = _refusal(
        lambda: ecr.tag_resource(
            resourceArn=arn,
            tags=[
                {"Key": "stage", "Value": "release"},
                {"Key": "owner", "Value": "platform"},
                {"Key": too_long, "Value": "x"},
            ],
        )
    )
    expected_msg = "Tag parameters are invalid"
    assert got == ("InvalidTagParameterException", expected_msg), (
        f"a 129-character key gave {got!r}, expected "
        f"{('InvalidTagParameterException', expected_msg)!r}"
    )
    # Hold absence for at least three times the observed tag-visibility latency.
    _tags_hold(ecr, arn, before, settle_s)

    longest = "k" * 128
    ecr.tag_resource(
        resourceArn=arn,
        tags=[
            {"Key": "stage", "Value": "release"},
            {"Key": "owner", "Value": "platform"},
            {"Key": longest, "Value": ""},
        ],
    )
    want = {"sim2real": CHECK, "stage": "release", "owner": "platform", longest: ""}
    _tags_become(ecr, arn, want)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
