"""delete-premium-repository-on-a-free-repository-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-premium-repository-on-a-free-repository-name-rejected"
GROUP = "repository-types"
SERVICES = ["ecr-public"]


def _refusal(call):
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_free(ecr, name):
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _missing(name, account):
    return (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{account}'",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeletePremiumRepository addresses only the premium type: naming a free repository is a
    not-found refusal, the free repository survives, and DeleteRepository then removes it.
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-ecrpub-typed-del-")
    made = ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=name: _drop_free(ecr, n))
    assert made["repository"]["repositoryName"] == name, f"created {made['repository']!r}"

    got = _refusal(lambda: ecr.delete_premium_repository(repositoryName=name))
    assert got == _missing(name, ctx.account), f"DeletePremiumRepository on a free name: {got!r}"

    still = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert [r["repositoryName"] for r in still] == [name], (
        f"the free repository should survive the premium delete; DescribeRepositories gave {still!r}"
    )
    images = ecr.describe_images(repositoryName=name, repositoryType="FREE")["imageDetails"]
    assert images == [], f"the surviving free repository should read empty, got {images!r}"

    ecr.delete_repository(repositoryName=name)
    gone = _refusal(lambda: ecr.describe_repositories(repositoryNames=[name]))
    assert gone == _missing(name, ctx.account), f"after DeleteRepository, DescribeRepositories gave {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
