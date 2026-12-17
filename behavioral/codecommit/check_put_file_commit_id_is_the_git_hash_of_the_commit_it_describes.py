"""put-file-commit-id-is-the-git-hash-of-the-commit-it-describes."""
from __future__ import annotations

import binascii
import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-file-commit-id-is-the-git-hash-of-the-commit-it-describes"
GROUP = "data-plane"
SERVICES = ["codecommit"]

_AUTHOR = "Pat Example"
_EMAIL = "pat@example.com"
_MESSAGES = {"first": "start the ledger", "second": "add a second file"}


def _object_id(kind: str, body: bytes) -> str:
    """The git object id: SHA-1 over the '<kind> <size>\\0' header and the body."""
    return hashlib.sha1(f"{kind} {len(body)}\0".encode() + body).hexdigest()


def _root_tree_id(entries: list[tuple[str, bytes]]) -> str:
    """The id of a root tree of regular files, entries sorted by name as git orders them."""
    body = b""
    for name, content in sorted(entries):
        body += f"100644 {name}\0".encode() + binascii.unhexlify(_object_id("blob", content))
    return _object_id("tree", body)


def _commit_body(commit: dict) -> bytes:
    """The git commit object a GetCommit answer describes, field for field."""
    lines = [f"tree {commit['treeId']}"]
    lines += [f"parent {p}" for p in commit["parents"]]
    for role in ("author", "committer"):
        who = commit[role]
        lines.append(f"{role} {who['name']} <{who['email']}> {who['date']}")
    return ("\n".join(lines) + "\n\n" + commit["message"]).encode()


def _teardown_repo(cc, name: str):
    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    return undo


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """The commitId PutFile returns is the SHA-1 of the git commit object GetCommit describes
    (its tree, parent, author, committer and message), and its treeId is the tree of the files.
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-cchash-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": "put-file-commit-hash"})
    ctx.on_cleanup(_teardown_repo(cc, repo))

    first_bytes = b"first line of the ledger\n"
    first = cc.put_file(
        repositoryName=repo, branchName="main", filePath="ledger.txt", fileContent=first_bytes,
        name=_AUTHOR, email=_EMAIL, commitMessage=_MESSAGES["first"],
    )
    second_bytes = b"a second file beside the ledger\n"
    second = cc.put_file(
        repositoryName=repo, branchName="main", filePath="aside.txt", fileContent=second_bytes,
        parentCommitId=first["commitId"], name=_AUTHOR, email=_EMAIL,
        commitMessage=_MESSAGES["second"],
    )

    expected_trees = {
        "first": _root_tree_id([("ledger.txt", first_bytes)]),
        "second": _root_tree_id([("aside.txt", second_bytes), ("ledger.txt", first_bytes)]),
    }
    for label, put in (("first", first), ("second", second)):
        assert put["treeId"] == expected_trees[label], (
            f"the {label} PutFile reported treeId {put['treeId']!r}; the root tree of its files "
            f"hashes to {expected_trees[label]!r}"
        )

    one = cc.get_commit(repositoryName=repo, commitId=first["commitId"])["commit"]
    two = cc.get_commit(repositoryName=repo, commitId=second["commitId"])["commit"]
    assert one["parents"] == [], f"the first commit lists parents {one['parents']!r}"
    assert two["parents"] == [first["commitId"]], (
        f"the second commit lists parents {two['parents']!r}, expected only the first commit"
    )
    for label, put, commit in (("first", first, one), ("second", second, two)):
        assert commit["treeId"] == put["treeId"], (
            f"GetCommit of the {label} commit reports treeId {commit['treeId']!r}, PutFile "
            f"reported {put['treeId']!r}"
        )
        assert (commit["author"]["name"], commit["author"]["email"]) == (_AUTHOR, _EMAIL), (
            f"the {label} commit's author is {commit['author']!r}"
        )
        assert commit["message"] == _MESSAGES[label], (
            f"the {label} commit's message is {commit['message']!r}, sent {_MESSAGES[label]!r}"
        )
        assert commit["committer"]["email"] == _EMAIL, (
            f"the {label} commit's committer email is {commit['committer']['email']!r}"
        )
        for role in ("author", "committer"):
            assert re.fullmatch(r"[0-9]+ [+-][0-9]{4}", commit[role]["date"]), (
                f"the {label} commit's {role} date {commit[role]['date']!r} is not '<epoch> +hhmm'"
            )
        body = _commit_body(commit)
        recomputed = _object_id("commit", body)
        assert recomputed == put["commitId"], (
            f"the {label} PutFile returned commitId {put['commitId']!r}, but the commit object "
            f"GetCommit describes hashes to {recomputed!r}: {body!r}"
        )

    tip = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert tip == second["commitId"], f"main points at {tip!r}, not the second commit"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
