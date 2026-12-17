"""list-archive-rules-small-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-archive-rules-small-pages-concatenate-to-unpaged-list"
GROUP = "archive-rules"
SERVICES = ["accessanalyzer"]

PAGE = 2
RULES = ["ledger-a", "ledger-b", "ledger-c", "ledger-d", "ledger-e"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(aa, name: str, budget_s: float) -> str:
    """The analyzer's first status other than CREATING, polled within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        status = aa.get_analyzer(analyzerName=name)["analyzer"]["status"]
        if status != "CREATING":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"analyzer did not leave CREATING within {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control",
      "resource:account-singleton:accessanalyzer-account-analyzer")
def run(ctx) -> None:
    """ListArchiveRules paged two at a time yields pages of at most two whose concatenation is the
    unpaged list, each rule exactly once, ending with no nextToken.
    """
    aa = ctx.client("accessanalyzer")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    analyzer = ctx.unique_name("sim2real-aa-rulepages-")
    aa.create_analyzer(analyzerName=analyzer, type="ACCOUNT", tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: aa.delete_analyzer(analyzerName=analyzer),
                             "ResourceNotFoundException"))
    status = _settle(aa, analyzer, max(10.0, min(120.0, left - 60)))
    assert status == "ACTIVE", f"analyzer settled at {status!r}, expected 'ACTIVE'"

    for rule in RULES:
        aa.create_archive_rule(analyzerName=analyzer, ruleName=rule,
                               filter={"resource": {"contains": [rule]}})

    whole = [r["ruleName"]
             for page in aa.get_paginator("list_archive_rules").paginate(analyzerName=analyzer)
             for r in page["archiveRules"]]
    assert sorted(whole) == sorted(RULES), f"unpaged list holds {whole!r}, created {RULES!r}"

    pages: list[list[str]] = []
    token = None
    for _ in range(len(RULES) + 2):
        kwargs = {"analyzerName": analyzer, "maxResults": PAGE}
        if token:
            kwargs["nextToken"] = token
        resp = aa.list_archive_rules(**kwargs)
        pages.append([r["ruleName"] for r in resp["archiveRules"]])
        token = resp.get("nextToken")
        if not token:
            break
    assert not token, f"paging did not finish within {len(RULES) + 2} pages: {pages!r}"
    sizes = [len(p) for p in pages]
    assert all(s <= PAGE for s in sizes), f"a page exceeded maxResults={PAGE}: sizes {sizes!r}"
    assert len(pages) >= 3, f"five rules at {PAGE} per page came back in {len(pages)} page(s): {pages!r}"
    joined = [name for page in pages for name in page]
    assert len(joined) == len(set(joined)), f"a rule appeared on two pages: {pages!r}"
    assert sorted(joined) == sorted(whole), (
        f"paged concatenation {joined!r} differs from the unpaged list {whole!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
