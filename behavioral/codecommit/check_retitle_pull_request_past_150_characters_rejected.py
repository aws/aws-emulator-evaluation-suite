"""retitle-pull-request-past-150-characters-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retitle-pull-request-past-150-characters-rejected"
GROUP = "pull-request-metadata"
SERVICES = ["codecommit"]

_TITLE_CEILING = 150


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _remove_repo(cc, name):
    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    return undo


def _title_of(length: int) -> str:
    words = "retitled pull request " * (length // 10 + 1)
    return words[:length - 1] + "."


def _open_pull_request(cc, repo: str, title: str) -> str:
    """A repository with a trunk and a topic branch one commit ahead, and a pull request between them."""
    base = cc.put_file(
        repositoryName=repo, branchName="trunk", filePath="notes.txt",
        fileContent=b"first line\n", commitMessage="seed trunk",
    )["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", base), (
        f"the seed commit id is not 40 hex characters: {len(base)} characters"
    )
    cc.create_branch(repositoryName=repo, branchName="topic", commitId=base)
    cc.put_file(
        repositoryName=repo, branchName="topic", filePath="notes.txt",
        fileContent=b"first line\nsecond line\n", parentCommitId=base, commitMessage="extend notes",
    )
    pr = cc.create_pull_request(
        title=title,
        targets=[{"repositoryName": repo, "sourceReference": "topic", "destinationReference": "trunk"}],
    )["pullRequest"]
    assert re.fullmatch(r"\d+", pr["pullRequestId"]), (
        f"the pull request id is not digits: {len(pr['pullRequestId'])} characters"
    )
    return pr["pullRequestId"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdatePullRequestTitle refuses a 151-character title with InvalidTitleException and keeps the
    old title, then accepts a 150-character title, which GetPullRequest reads back whole."""
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-ccprtitle-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})
    ctx.on_cleanup(_remove_repo(cc, repo))

    first_title = "notes gain a second line"
    pr_id = _open_pull_request(cc, repo, first_title)

    at_ceiling = _title_of(_TITLE_CEILING)
    past_ceiling = _title_of(_TITLE_CEILING + 1)
    assert (len(at_ceiling), len(past_ceiling)) == (_TITLE_CEILING, _TITLE_CEILING + 1), (
        f"built titles of {len(at_ceiling)} and {len(past_ceiling)} characters"
    )

    got = _refused(lambda: cc.update_pull_request_title(pullRequestId=pr_id, title=past_ceiling))
    assert got == (
        "InvalidTitleException",
        "The title of the pull request is not valid. Titles must contain at least one valid "
        "character, and cannot exceed 150 valid characters.",
    ), f"a 151-character title answered {got!r}"

    held = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]["title"]
    assert held == first_title, f"after the refused update the title reads {held!r}"

    updated = cc.update_pull_request_title(pullRequestId=pr_id, title=at_ceiling)["pullRequest"]
    assert updated["title"] == at_ceiling, (
        f"the update answered a title of {len(updated['title'])} characters"
    )

    stored = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]["title"]
    assert stored == at_ceiling, (
        f"GetPullRequest reads a title of {len(stored)} characters, expected {_TITLE_CEILING}: "
        f"{stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
