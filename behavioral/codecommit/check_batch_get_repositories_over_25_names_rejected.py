"""batch-get-repositories-over-25-names-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'batch-get-repositories-over-25-names-rejected'
GROUP = 'repositories'
SERVICES = ['codecommit']

MAX_NAMES = 25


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BatchGetRepositories takes up to 25 names, reporting each unknown one as not found, and
    refuses 26 names with MaximumRepositoryNamesExceededException.
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-batchget-")

    cc.create_repository(repositoryName=repo, repositoryDescription="sim2real batch names",
                         tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))

    absent = [f"{repo}-none-{i:03d}" for i in range(MAX_NAMES)]

    full = cc.batch_get_repositories(repositoryNames=[repo] + absent[: MAX_NAMES - 1])
    found = [m["repositoryName"] for m in full["repositories"]]
    assert found == [repo], f"{MAX_NAMES} names found {found!r}; want only the created one"
    missing = set(full["repositoriesNotFound"])
    assert missing == set(absent[: MAX_NAMES - 1]), (
        f"repositoriesNotFound held {len(missing)} names, {sorted(missing - set(absent))[:3]!r} "
        f"unexpected; want the {MAX_NAMES - 1} names never created"
    )
    errors = {(e.get("repositoryName"), e.get("errorCode")) for e in full.get("errors", [])}
    want_errors = {(n, "RepositoryDoesNotExistException") for n in absent[: MAX_NAMES - 1]}
    assert errors == want_errors, (
        f"errors carried {len(errors)} entries such as {sorted(errors)[:2]!r}; want each unknown "
        f"name with RepositoryDoesNotExistException"
    )

    got = _refusal(lambda: cc.batch_get_repositories(repositoryNames=[repo] + absent))
    want = ("MaximumRepositoryNamesExceededException",
            f"repositoryNames has too many repository names.  Maximum allowed is {MAX_NAMES}")
    assert got == want, f"{MAX_NAMES + 1} names answered {got!r}, want {want!r}"

    single = cc.batch_get_repositories(repositoryNames=[repo])
    assert [m["repositoryName"] for m in single["repositories"]] == [repo], (
        f"after the refused batch the repository reads as {single['repositories']!r}"
    )
    assert single["repositoriesNotFound"] == [], (
        f"a batch of the one created name reported {single['repositoriesNotFound']!r} not found"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
