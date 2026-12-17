"""untag-resource-on-a-deleted-repository-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-on-a-deleted-repository-rejected"
GROUP = "tagging"
SERVICES = ["ecr-public"]


def _public(ctx):
    # The public registry's control plane answers in us-east-1 only.
    return ctx.client("ecr-public", region="us-east-1")


def _refused(call):
    """(code, message) of a call that must be refused; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _drop(ecr, name):
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _tag_map(ecr, arn):
    return {t["Key"]: t["Value"] for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once a repository is deleted its ARN refuses UntagResource and TagResource as not found, and
    a repository recreated under the same name starts without the deleted one's tags."""
    ecr = _public(ctx)
    name = ctx.unique_name("sim2real-ecrpub-untg-")
    arn = ecr.create_repository(
        repositoryName=name,
        tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "stage", "Value": "old"},
              {"Key": "owner", "Value": "old"}],
    )["repository"]["repositoryArn"]
    ctx.on_cleanup(lambda n=name: _drop(ecr, n))

    # Control on the live repository: UntagResource removes exactly the named key.
    ecr.untag_resource(resourceArn=arn, tagKeys=["owner"])
    live = _tag_map(ecr, arn)
    assert live == {"sim2real": CHECK, "stage": "old"}, f"tags after untagging owner: {live!r}"

    ecr.delete_repository(repositoryName=name)
    missing = (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'",
    )
    got = _refused(lambda: ecr.untag_resource(resourceArn=arn, tagKeys=["stage"]))
    assert got == missing, f"UntagResource on the deleted repository's ARN: {got!r}"
    got = _refused(lambda: ecr.tag_resource(resourceArn=arn, tags=[{"Key": "stage", "Value": "new"}]))
    assert got == missing, f"TagResource on the deleted repository's ARN: {got!r}"
    got = _refused(lambda: ecr.list_tags_for_resource(resourceArn=arn))
    assert got == missing, f"ListTagsForResource on the deleted repository's ARN: {got!r}"

    # The same name comes back as a new repository carrying only the tags it was created with.
    again = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]
    assert again["repositoryArn"] == arn, (
        f"a recreated repository's ARN derives from its name: {again['repositoryArn']!r} vs {arn!r}"
    )
    fresh = _tag_map(ecr, arn)
    assert fresh == {"sim2real": CHECK}, (
        f"the recreated repository must not inherit the deleted one's tags; tags {fresh!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
