"""rename-repository-to-a-101-character-name-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rename-repository-to-a-101-character-name-rejected"
GROUP = "repository-naming"
SERVICES = ["codecommit"]

_NAME_CEILING = 100


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _drop_repository(cc, name):
    """Delete repository ``name``; a repository that is already gone is fine."""

    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    return undo


def _padded(stem: str, length: int) -> str:
    return (stem + "-" + "r" * length)[:length]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateRepositoryName refuses a 101-character new name with InvalidRepositoryNameException and
    leaves the repository under its old name, then renames it to a 100-character name, which keeps
    its repository id and retires the old name."""
    cc = ctx.client("codecommit")
    original = ctx.unique_name("sim2real-ccrename-")
    at_ceiling = _padded(original, _NAME_CEILING)
    past_ceiling = at_ceiling + "r"
    assert len(at_ceiling) == _NAME_CEILING and len(past_ceiling) == _NAME_CEILING + 1, (
        f"built names of {len(at_ceiling)} and {len(past_ceiling)} characters"
    )

    made = cc.create_repository(
        repositoryName=original, tags={"sim2real": CHECK}
    )["repositoryMetadata"]
    ctx.on_cleanup(_drop_repository(cc, original))
    repo_id = made["repositoryId"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", repo_id), (
        f"the new repository id is not a UUID: {len(repo_id)} characters"
    )

    try:
        accepted = cc.update_repository_name(oldName=original, newName=past_ceiling)
    except ClientError as exc:
        err = exc.response.get("Error", {})
        got = (err.get("Code"), err.get("Message"))
    else:
        ctx.on_cleanup(_drop_repository(cc, past_ceiling))
        raise AssertionError(f"the rename to a 101-character name was accepted: {accepted!r}")
    assert got == (
        "InvalidRepositoryNameException",
        "The repository name exceeds the maximum number of allowed characters. Repository names "
        "can be any valid combination of letters, numbers, periods, underscores, and dashes "
        "between 1 and 100 characters in length. Names are case sensitive. For more information, "
        "see Limits in the AWS CodeCommit User Guide.",
    ), f"renaming to a 101-character name answered {got!r}"

    kept = cc.get_repository(repositoryName=original)["repositoryMetadata"]
    assert (kept["repositoryName"], kept["repositoryId"]) == (original, repo_id), (
        f"after the refused rename the old name reads {kept['repositoryName']!r}, "
        f"same id: {kept['repositoryId'] == repo_id!r}"
    )

    ctx.on_cleanup(_drop_repository(cc, at_ceiling))
    cc.update_repository_name(oldName=original, newName=at_ceiling)

    renamed = cc.get_repository(repositoryName=at_ceiling)["repositoryMetadata"]
    assert renamed["repositoryName"] == at_ceiling, (
        f"the 100-character name reads back as {len(renamed['repositoryName'])} characters"
    )
    assert renamed["repositoryId"] == repo_id, "the rename gave the repository a new id"

    gone = _refusal(lambda: cc.get_repository(repositoryName=original))
    assert gone == ("RepositoryDoesNotExistException", f"{original} for {ctx.account}"), (
        f"reading the retired name answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
