"""untag-resource-tag-key-over-128-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-tag-key-over-128-characters-rejected"
GROUP = "repository-tagging"
SERVICES = ["ecr-public"]

_KEY_LIMIT = 128


def _refused(fn):
    """(code, message) that ``fn`` is refused with; a call that succeeds raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _remove_repository(ecr, name):
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _tag_map(ecr, arn):
    return {t["Key"]: t["Value"] for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource refuses a 129-character key and removes nothing, while the 128-character key
    held by the same repository is accepted and removed.

    Reference: https://docs.aws.amazon.com/AmazonECRPublic/latest/APIReference/API_UntagResource.html
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-untaglong-")
    at_limit = "q" * _KEY_LIMIT
    over_limit = "q" * (_KEY_LIMIT + 1)
    arn = ecr.create_repository(
        repositoryName=name,
        tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": at_limit, "Value": "edge"}],
    )["repository"]["repositoryArn"]
    ctx.on_cleanup(lambda: _remove_repository(ecr, name))
    assert arn == f"arn:aws:ecr-public::{ctx.account}:repository/{name}", (
        f"CreateRepository answered the ARN {arn!r}"
    )

    before = _tag_map(ecr, arn)
    assert before == {"sim2real": CHECK, at_limit: "edge"}, (
        f"the repository was created with a 128-character key but its tags read {sorted(before)!r}"
    )

    over = _refused(lambda: ecr.untag_resource(resourceArn=arn, tagKeys=[over_limit, at_limit]))
    assert over == (
        "InvalidParameterException",
        "Invalid parameter at 'tagKeys' failed to satisfy constraint: 'Member must satisfy "
        f"constraint: [Member must have length less than or equal to {_KEY_LIMIT}, Member must "
        "have length greater than or equal to 1]'",
    ), (
        f"UntagResource naming a 129-character key answered {over!r}"
    )
    kept = _tag_map(ecr, arn)
    assert kept == before, (
        f"the refused request still changed the tag keys to {sorted(len(k) for k in kept)!r}"
    )

    ecr.untag_resource(resourceArn=arn, tagKeys=[at_limit])
    after = _tag_map(ecr, arn)
    assert after == {"sim2real": CHECK}, (
        f"removing the 128-character key left tag keys of lengths {sorted(len(k) for k in after)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
