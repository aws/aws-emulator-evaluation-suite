"""set-repository-state-rejects-the-free-repository-type."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-repository-state-rejects-the-free-repository-type"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Only a premium repository has a publication state: SetRepositoryState with type FREE is an
    invalid parameter even for an existing free repository, which is left as it was.
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-ecrpub-state-")
    ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=name: _drop_free(ecr, n))
    before = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert [r["repositoryName"] for r in before] == [name], f"DescribeRepositories gave {before!r}"

    got = _refusal(
        lambda: ecr.set_repository_state(repositoryName=name, repositoryType="FREE", state="AVAILABLE")
    )
    assert got == (
        "InvalidParameterException",
        "Invalid parameter at 'repositoryType' failed to satisfy constraint: "
        "'repositoryType 'FREE' does not support setting repository state; only 'PREMIUM' does'",
    ), f"SetRepositoryState with type FREE: {got!r}"

    # The legal type passes the type gate and is refused only because no premium repository
    # of this name exists.
    premium = _refusal(
        lambda: ecr.set_repository_state(repositoryName=name, repositoryType="PREMIUM", state="AVAILABLE")
    )
    assert premium == (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'",
    ), f"SetRepositoryState with type PREMIUM: {premium!r}"

    after = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert after == before, f"the free repository changed: before {before!r}, after {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
