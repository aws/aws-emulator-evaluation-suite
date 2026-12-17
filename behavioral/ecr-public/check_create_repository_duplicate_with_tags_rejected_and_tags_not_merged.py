"""create-repository-duplicate-with-tags-rejected-and-tags-not-merged."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-repository-duplicate-with-tags-rejected-and-tags-not-merged"
GROUP = "repository-lifecycle"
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
    """A second CreateRepository on a taken name is refused RepositoryAlreadyExistsException, and
    the tags it carried never reach the existing repository, whose identity is unchanged."""
    ecr = _public(ctx)
    name = ctx.unique_name("sim2real-ecrpub-dupt-")
    first = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "origin", "Value": "first"}]
    )["repository"]
    ctx.on_cleanup(lambda n=name: _drop(ecr, n))
    arn = first["repositoryArn"]
    assert _tag_map(ecr, arn) == {"sim2real": CHECK, "origin": "first"}, (
        f"the first create's tags: {_tag_map(ecr, arn)!r}"
    )

    got = _refused(
        lambda: ecr.create_repository(
            repositoryName=name,
            tags=[{"Key": "origin", "Value": "second"}, {"Key": "extra", "Value": "duplicate"}],
        )
    )
    assert got == (
        "RepositoryAlreadyExistsException",
        f"The repository with name '{name}' already exists in the registry with id '{ctx.account}'",
    ), f"duplicate CreateRepository: {got!r}"

    after = _tag_map(ecr, arn)
    assert after == {"sim2real": CHECK, "origin": "first"}, (
        f"the refused create's tags must not reach the existing repository; tags now {after!r}"
    )
    described = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert [(r["repositoryArn"], r["createdAt"]) for r in described] == [
        (arn, first["createdAt"])
    ], f"the existing repository should be untouched by the refused create: {described!r}"

    # Control: the same tag change applied through TagResource does land.
    ecr.tag_resource(
        resourceArn=arn,
        tags=[{"Key": "origin", "Value": "second"}, {"Key": "extra", "Value": "duplicate"}],
    )
    merged = _tag_map(ecr, arn)
    assert merged == {"sim2real": CHECK, "origin": "second", "extra": "duplicate"}, (
        f"TagResource should overwrite origin and add extra; tags now {merged!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
