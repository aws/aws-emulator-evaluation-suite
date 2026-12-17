"""update-repository-description-over-1000-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-repository-description-over-1000-characters-rejected'
GROUP = 'repositories'
SERVICES = ['codecommit']

MAX_DESCRIPTION = 1000


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message", "")
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _teardown(undo, *gone_codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return run_undo


def _text(size: int, seed: str) -> str:
    return (seed * (size // len(seed) + 1))[:size]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateRepositoryDescription accepts a 1,000-character description and refuses 1,001 with
    InvalidRepositoryDescriptionException, leaving the accepted description on the repository.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/limits.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-descr-")

    cc.create_repository(repositoryName=repo, repositoryDescription="short start",
                         tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))

    at_limit = _text(MAX_DESCRIPTION, "Orchard ledger. ")
    cc.update_repository_description(repositoryName=repo, repositoryDescription=at_limit)
    read = cc.get_repository(repositoryName=repo)["repositoryMetadata"]
    assert read.get("repositoryDescription") == at_limit, (
        f"GetRepository holds a {len(read.get('repositoryDescription', ''))}-character description "
        f"after a {MAX_DESCRIPTION}-character update"
    )

    over = _text(MAX_DESCRIPTION + 1, "Harvest notes. ")
    got = _refusal(lambda: cc.update_repository_description(
        repositoryName=repo, repositoryDescription=over))
    want = ("InvalidRepositoryDescriptionException",
            f"The repository description cannot exceed {MAX_DESCRIPTION} characters.")
    assert got == want, (
        f"a {MAX_DESCRIPTION + 1}-character description answered {got!r}, want {want!r}"
    )

    batch = cc.batch_get_repositories(repositoryNames=[repo])
    kept = [(m["repositoryName"], m.get("repositoryDescription")) for m in batch["repositories"]]
    assert kept == [(repo, at_limit)], (
        f"BatchGetRepositories after the refused update shows "
        f"{[(n, len(d or '')) for n, d in kept]!r}; want the {MAX_DESCRIPTION}-character text"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
