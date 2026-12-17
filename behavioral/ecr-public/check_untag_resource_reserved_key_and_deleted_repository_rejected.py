"""untag-resource-reserved-key-and-deleted-repository-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-reserved-key-and-deleted-repository-rejected"
GROUP = "tagging"
SERVICES = ["ecr-public"]


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _remove_repository(ecr, name):
    try:
        ecr.delete_repository(repositoryName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _tag_map(ecr, arn):
    return {t["Key"]: t["Value"] for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource of a key never set is a no-op, a reserved aws: key is refused and leaves every
    tag in place, a set key is removed alone, and a deleted repository's ARN is refused.
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-untag-")
    made = ecr.create_repository(repositoryName=name, tags=[
        {"Key": "sim2real", "Value": CHECK}, {"Key": "stage", "Value": "draft"}])
    ctx.on_cleanup(lambda n=name: _remove_repository(ecr, n))
    arn = made["repository"]["repositoryArn"]
    shape = rf"arn:[^:]+:ecr-public::{ctx.account}:repository/{re.escape(name)}"
    assert re.fullmatch(shape, arn), (
        f"CreateRepository returned an ARN of an unexpected shape ({len(arn)} characters)"
    )
    start = {"sim2real": CHECK, "stage": "draft"}
    assert _tag_map(ecr, arn) == start, f"the new repository carried {_tag_map(ecr, arn)!r}"

    ecr.untag_resource(resourceArn=arn, tagKeys=["owner"])
    assert _tag_map(ecr, arn) == start, f"untagging an absent key left {_tag_map(ecr, arn)!r}"

    reserved = _refused(lambda: ecr.untag_resource(resourceArn=arn, tagKeys=["aws:stage"]))
    assert reserved == (
        "InvalidTagParameterException", "Caller is an end user and not allowed to mutate system tags"
    ), f"untagging an aws: key answered {reserved!r}"
    assert _tag_map(ecr, arn) == start, f"the refused untag left {_tag_map(ecr, arn)!r}"

    ecr.untag_resource(resourceArn=arn, tagKeys=["stage"])
    remaining = _tag_map(ecr, arn)
    assert remaining == {"sim2real": CHECK}, f"untagging 'stage' left {remaining!r}"

    ecr.delete_repository(repositoryName=name)
    gone = _refused(lambda: ecr.untag_resource(resourceArn=arn, tagKeys=["sim2real"]))
    assert gone == (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'",
    ), f"untagging the deleted repository answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
