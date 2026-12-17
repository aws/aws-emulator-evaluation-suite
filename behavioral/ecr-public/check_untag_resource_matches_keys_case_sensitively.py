"""untag-resource-matches-keys-case-sensitively."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-matches-keys-case-sensitively"
GROUP = "tagging"
SERVICES = ["ecr-public"]


def _drop_when_gone(undo, missing_code):
    """Cleanup running ``undo``; only ``missing_code`` counts as already deleted."""

    def drop():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing_code:
                raise

    return drop


def _tag_map(ecr, arn):
    listed = ecr.list_tags_for_resource(resourceArn=arn)["tags"]
    return {t["Key"]: t["Value"] for t in listed}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tag keys are case-sensitive: Env and env are held as two tags, UntagResource with a case
    variant or a key never set is accepted and removes nothing, and only the exact key is removed.

    Reference: https://docs.aws.amazon.com/AmazonECRPublic/latest/APIReference/API_UntagResource.html
    """
    ecr = ctx.client("ecr-public")
    repo = ctx.unique_name("sim2real-untagcase-")
    arn = ecr.create_repository(repositoryName=repo, tags=[
        {"Key": "sim2real", "Value": CHECK}, {"Key": "env", "Value": "lower"},
    ])["repository"]["repositoryArn"]
    ctx.on_cleanup(_drop_when_gone(
        lambda: ecr.delete_repository(repositoryName=repo), "RepositoryNotFoundException"))

    ecr.tag_resource(resourceArn=arn, tags=[{"Key": "Env", "Value": "upper"}])
    both = _tag_map(ecr, arn)
    assert both == {"sim2real": CHECK, "env": "lower", "Env": "upper"}, (
        f"tagging Env beside env left {both!r}"
    )

    ecr.untag_resource(resourceArn=arn, tagKeys=["ENV", "never-set"])
    untouched = _tag_map(ecr, arn)
    assert untouched == both, f"untagging ENV and never-set changed the tags to {untouched!r}"

    ecr.untag_resource(resourceArn=arn, tagKeys=["Env"])
    final = _tag_map(ecr, arn)
    assert final == {"sim2real": CHECK, "env": "lower"}, f"untagging Env left {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
