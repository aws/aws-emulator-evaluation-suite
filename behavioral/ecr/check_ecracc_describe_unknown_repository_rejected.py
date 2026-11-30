"""ecracc-describe-unknown-repository-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecracc-describe-unknown-repository-rejected"
GROUP = "reference"
SERVICES = ["ecr"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeRepositories derives a repository's ARN and URI from its name and the registry; a
    name listed twice in one call is not deduplicated, and one missing name beside valid ones
    fails the whole call with the exact RepositoryNotFoundException AWS reports for that name.
    """
    ecr = ctx.client("ecr")
    repo = _repo(ctx)
    name = repo["repositoryName"]
    found = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert [r["repositoryName"] for r in found] == [name], f"by name: {found!r}"
    uri = found[0]["repositoryUri"]
    host, _, path = uri.partition("/")
    assert path == name, f"the URI path must be the repository name; {uri!r}"
    assert host.startswith(f"{found[0]['registryId']}.dkr.ecr.{ctx.region}."), (
        f"the URI host must start with registry id and region; {uri!r}")
    assert found[0]["repositoryArn"].endswith(f":repository/{name}"), f"ARN {found[0]!r}"

    twice = ecr.describe_repositories(repositoryNames=[name, name])["repositories"]
    assert [r["repositoryName"] for r in twice] == [name, name], (
        f"the same name listed twice must not be deduplicated; got {twice!r}")

    missing = name + "-missing"
    code, message = _error(lambda: ecr.describe_repositories(repositoryNames=[name, missing]))
    assert code == "RepositoryNotFoundException", (
        f"one missing name among existing ones must fail the whole call; got {code!r}")
    expected = (f"The repository with name '{missing}' does not exist in the registry "
                f"with id '{ctx.account}'")
    assert message == expected, f"expected {expected!r}, got {message!r}"


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; ``not_found`` codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _repo(ctx) -> dict:
    """An empty ECR repository of our own; force-deleted on cleanup."""
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-ecracc-repo-")
    repo = ecr.create_repository(repositoryName=name,
                                 tags=[{"Key": "sim2real", "Value": "ecracc"}])["repository"]
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=name, force=True),
        "RepositoryNotFoundException"))
    return repo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
