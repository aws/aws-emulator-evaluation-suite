"""untag-resource-unset-keys-remove-nothing-and-set-keys-are-removed."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-unset-keys-remove-nothing-and-set-keys-are-removed"
GROUP = "repository-tagging"
SERVICES = ["ecr-public"]


def _remove_repository(ecr, name):
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _tag_map(ecr, arn):
    return {t["Key"]: t["Value"] for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UntagResource succeeds for keys the repository never had and for an empty key list without
    touching its tags; a mixed list removes exactly the keys that were set, matched case-sensitively.

    Reference: https://docs.aws.amazon.com/AmazonECRPublic/latest/APIReference/API_UntagResource.html
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-untagset-")
    start = {"sim2real": CHECK, "Owner": "platform", "stage": "beta", "cost": ""}
    arn = ecr.create_repository(
        repositoryName=name, tags=[{"Key": k, "Value": v} for k, v in start.items()],
    )["repository"]["repositoryArn"]
    ctx.on_cleanup(lambda: _remove_repository(ecr, name))
    assert arn == f"arn:aws:ecr-public::{ctx.account}:repository/{name}", (
        f"CreateRepository answered the ARN {arn!r}"
    )

    first = _tag_map(ecr, arn)
    assert first == start, f"the repository's tags read {first!r} instead of {start!r}"

    ecr.untag_resource(resourceArn=arn, tagKeys=["never-set", "owner"])
    unset = _tag_map(ecr, arn)
    assert unset == start, f"removing keys that were never set changed the tags to {unset!r}"

    ecr.untag_resource(resourceArn=arn, tagKeys=[])
    empty = _tag_map(ecr, arn)
    assert empty == start, f"an empty key list changed the tags to {empty!r}"

    ecr.untag_resource(resourceArn=arn, tagKeys=["stage", "never-set", "cost", "stage"])
    mixed = _tag_map(ecr, arn)
    assert mixed == {"sim2real": CHECK, "Owner": "platform"}, (
        f"removing two set keys beside an unset one left the tags {mixed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
