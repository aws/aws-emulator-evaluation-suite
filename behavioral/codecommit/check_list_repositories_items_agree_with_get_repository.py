"""list-repositories-items-agree-with-get-repository."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-repositories-items-agree-with-get-repository"
GROUP = "repositories"
SERVICES = ["codecommit"]

_REPO_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(cc, order: str) -> list:
    """Every (name, id) pair ListRepositories returns sorted by name in ``order``, all pages."""
    pages = cc.get_paginator("list_repositories").paginate(sortBy="repositoryName", order=order)
    return [(r["repositoryName"], r["repositoryId"]) for page in pages for r in page["repositories"]]


def _own_listing(cc, order: str, stem: str, want: set, budget_s: float = 60.0) -> list:
    """The listing in ``order`` narrowed to names under ``stem``, polled until they are ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        own = [pair for pair in _listed(cc, order) if pair[0].startswith(stem)]
        if {name for name, _ in own} == want:
            return own
        if time.monotonic() > deadline:
            raise AssertionError(f"ListRepositories ({order}) shows {own!r}, expected exactly {sorted(want)!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListRepositories item carries the repositoryId GetRepository reports for that name,
    the name sort honours both orders, and a deleted repository leaves the listing.
    """
    cc = ctx.client("codecommit")
    stem = ctx.unique_name("sim2real-list-agree-")
    names = [f"{stem}-a", f"{stem}-b"]
    meta = {}
    for name in names:
        cc.create_repository(repositoryName=name, tags={"sim2real": "list-agree"})
        ctx.on_cleanup(
            _teardown(lambda n=name: cc.delete_repository(repositoryName=n), "RepositoryDoesNotExistException")
        )
        got = cc.get_repository(repositoryName=name)["repositoryMetadata"]
        assert got.get("repositoryName") == name, f"GetRepository answered for {got.get('repositoryName')!r}"
        assert _REPO_ID.fullmatch(got.get("repositoryId") or ""), "repositoryId is not a UUID"
        meta[name] = got["repositoryId"]
    assert meta[names[0]] != meta[names[1]], "two repositories share one repositoryId"

    ascending = _own_listing(cc, "ascending", stem, set(names))
    assert ascending == [(n, meta[n]) for n in names], (
        f"ascending listing of own repositories is {[n for n, _ in ascending]!r} with ids "
        f"{'matching' if dict(ascending) == meta else 'differing from'} GetRepository"
    )
    descending = _own_listing(cc, "descending", stem, set(names))
    assert descending == [(n, meta[n]) for n in reversed(names)], (
        f"descending listing of own repositories is {[n for n, _ in descending]!r} with ids "
        f"{'matching' if dict(descending) == meta else 'differing from'} GetRepository"
    )

    gone = names[1]
    deleted = cc.delete_repository(repositoryName=gone).get("repositoryId")
    assert deleted == meta[gone], "DeleteRepository returned another repositoryId than GetRepository reported"
    remaining = _own_listing(cc, "ascending", stem, {names[0]})
    assert remaining == [(names[0], meta[names[0]])], (
        f"after the delete the listing shows {[n for n, _ in remaining]!r}, expected only the survivor"
    )
    try:
        cc.get_repository(repositoryName=gone)
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError("GetRepository still answers for the deleted repository")
    expected = ("RepositoryDoesNotExistException", f"{gone} for {ctx.account}")
    assert refusal == expected, f"GetRepository of the deleted repository gave {refusal!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
