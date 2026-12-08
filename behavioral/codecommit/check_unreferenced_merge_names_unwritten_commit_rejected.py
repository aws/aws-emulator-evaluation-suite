"""unreferenced-merge-names-unwritten-commit-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'unreferenced-merge-names-unwritten-commit-rejected'
GROUP = 'merge'
SERVICES = ['codecommit']

_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_NEVER_WRITTEN = "fedcba9876543210fedcba9876543210fedcba98"
_NO_SUCH_BRANCH = "never-created"
_NOT_FOUND_PREFIX = "AWS CodeCommit could not find the commit specifier "
_NOT_FOUND_SUFFIX = (
    ". Either the specifier does not exist, or the commit has not yet been pushed to the remote "
    "repository."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the merge to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A merge without a branch update naming a commit id or branch the repository never held
    is refused and moves no branch; the same merge between real commits works.
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("umrg-")

    created = cc.create_repository(
        repositoryName=repo, repositoryDescription="merge refusal",
        tags={"purpose": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))
    assert created["repositoryMetadata"]["repositoryName"] == repo, (
        f"CreateRepository echoed {created['repositoryMetadata'].get('repositoryName')!r}"
    )

    base = cc.put_file(
        repositoryName=repo, branchName="trunk", filePath="base.txt",
        fileContent=b"base line\n", commitMessage="base",
    )["commitId"]
    assert _HEX40.match(base), f"first commit id has shape {len(base)} chars: {base!r}"
    cc.create_branch(repositoryName=repo, branchName="topic", commitId=base)
    tip = cc.put_file(
        repositoryName=repo, branchName="topic", parentCommitId=base, filePath="topic.txt",
        fileContent=b"topic line\n", commitMessage="topic",
    )["commitId"]
    assert _HEX40.match(tip), f"topic commit id has shape {len(tip)} chars: {tip!r}"

    # Positive control: the legal neighbour of each refused call below.
    merged = cc.create_unreferenced_merge_commit(
        repositoryName=repo, sourceCommitSpecifier=tip, destinationCommitSpecifier=base,
        mergeOption="THREE_WAY_MERGE", authorName="Merge Author", email="merge@example.com",
        commitMessage="merge topic",
    )["commitId"]
    assert _HEX40.match(merged), f"merge commit id is not 40 hex characters: {merged!r}"
    parents = cc.get_commit(repositoryName=repo, commitId=merged)["commit"]["parents"]
    assert parents == [base, tip], (
        f"merge commit parents {parents!r} are not [destination, source]"
    )

    cases = [
        ("destination", dict(sourceCommitSpecifier=tip, destinationCommitSpecifier=_NEVER_WRITTEN)),
        ("source", dict(sourceCommitSpecifier=_NEVER_WRITTEN, destinationCommitSpecifier=base)),
        ("branch", dict(sourceCommitSpecifier=_NO_SUCH_BRANCH, destinationCommitSpecifier="trunk")),
    ]
    for label, specifiers in cases:
        code, message = _refusal(lambda s=specifiers: cc.create_unreferenced_merge_commit(
            repositoryName=repo, mergeOption="THREE_WAY_MERGE", **s))
        assert code == "CommitDoesNotExistException", (
            f"an unwritten {label} specifier gave code {code!r}"
        )
        # The template names the specifier between a fixed prefix and suffix.
        assert message.startswith(_NOT_FOUND_PREFIX) and message.endswith(_NOT_FOUND_SUFFIX), (
            f"an unwritten {label} specifier gave message {message!r}"
        )

    # Independent reads: no branch moved, and the unwritten id still names no object.
    heads = {
        b: cc.get_branch(repositoryName=repo, branchName=b)["branch"]["commitId"]
        for b in ("trunk", "topic")
    }
    assert heads == {"trunk": base, "topic": tip}, (
        f"branch heads moved after refused merges: trunk at base={heads['trunk'] == base}, "
        f"topic at tip={heads['topic'] == tip}"
    )
    branches = sorted(
        name for page in cc.get_paginator("list_branches").paginate(repositoryName=repo)
        for name in page["branches"]
    )
    assert branches == ["topic", "trunk"], f"branches after refused merges: {branches!r}"
    code, message = _refusal(lambda: cc.get_commit(repositoryName=repo, commitId=_NEVER_WRITTEN))
    assert code == "CommitIdDoesNotExistException", (
        f"reading the unwritten commit id after the refused merges gave code {code!r}"
    )
    assert message.startswith("Could not retrieve ") and message.endswith(_NEVER_WRITTEN), (
        f"reading the unwritten commit id after the refused merges gave message {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
