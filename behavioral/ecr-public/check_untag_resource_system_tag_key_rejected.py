"""untag-resource-system-tag-key-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-system-tag-key-rejected"
GROUP = "repository-tagging"
SERVICES = ["ecr-public"]

_SYSTEM_TAGS = "Caller is an end user and not allowed to mutate system tags"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; an answer instead raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, it answered {answer!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_map(ecr, arn):
    return {t["Key"]: t["Value"] for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource refuses a key in the reserved aws: namespace as a system tag and removes
    nothing, even the user keys listed beside it; the same keys without it are removed."""
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-untagsys-")
    repo = ecr.create_repository(
        repositoryName=name,
        tags=[
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "owner", "Value": "platform"},
            {"Key": "stage", "Value": "beta"},
        ],
    )["repository"]
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=name, force=True),
                             "RepositoryNotFoundException"))
    arn = repo["repositoryArn"]
    assert re.fullmatch(
        rf"arn:aws:ecr-public::{ctx.account}:repository/{re.escape(name)}", arn), (
        f"the created repository's ARN {arn!r} is not the registry-wide repository ARN form"
    )
    before = _tag_map(ecr, arn)
    assert before == {"sim2real": CHECK, "owner": "platform", "stage": "beta"}, (
        f"the repository was created with three tags but lists {before!r}"
    )

    lone = _refusal(lambda: ecr.untag_resource(resourceArn=arn, tagKeys=["aws:origin"]))
    assert lone == ("InvalidTagParameterException", _SYSTEM_TAGS), (
        f"UntagResource of one aws: key answered {lone!r}"
    )

    mixed = _refusal(lambda: ecr.untag_resource(
        resourceArn=arn, tagKeys=["owner", "aws:origin", "stage"]))
    assert mixed == ("InvalidTagParameterException", _SYSTEM_TAGS), (
        f"UntagResource of two user keys and one aws: key answered {mixed!r}"
    )
    kept = _tag_map(ecr, arn)
    assert kept == before, f"the refused untag changed the tag set from {before!r} to {kept!r}"

    # The same request less the reserved key is accepted and removes exactly those two keys.
    ecr.untag_resource(resourceArn=arn, tagKeys=["owner", "stage"])
    after = _tag_map(ecr, arn)
    assert after == {"sim2real": CHECK}, (
        f"removing owner and stage should leave only the sim2real tag, the repository lists {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
