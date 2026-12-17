"""list-projects-page-size-bound-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-projects-page-size-bound-rejected"
GROUP = "projects"
SERVICES = ["bedrock"]

_MAX_PAGE = 100
_PAGE_CAP = 60


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(br, size: int, pid: str):
    """Page through active projects ``size`` at a time; (pages, summary for ``pid`` or None)."""
    pages, found, token = 0, None, None
    while True:
        kwargs = {"statusFilter": "active", "maxResults": size}
        if token:
            kwargs["nextToken"] = token
        page = br.list_projects(**kwargs)
        pages += 1
        members = page["projectSummaries"]
        assert len(members) <= size, f"maxResults={size} answered a page of {len(members)} summaries"
        for summary in members:
            if summary["id"] == pid:
                found = summary
        token = page.get("nextToken")
        if not token:
            return pages, found
        assert pages < _PAGE_CAP, f"maxResults={size} still had a nextToken after {pages} pages"


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListProjects refuses a page size one above its maximum of 100, while 100 and 1 are honoured
    on every page of the active listing and paging at either size reaches the caller's new project.
    """
    br = ctx.client("bedrock")
    made = br.create_project(name=ctx.unique_name("sim2real-behav-bedrock-pages-"))
    pid = made["id"]
    ctx.on_cleanup(_teardown(lambda p=pid: br.archive_project(projectIdentifier=p),
                             "ResourceNotFoundException"))

    try:
        over = br.list_projects(statusFilter="active", maxResults=_MAX_PAGE + 1)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"maxResults={_MAX_PAGE + 1} was accepted with keys {sorted(over)!r}")
    want = ("ValidationException",
            "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
            f"Member must have value less than or equal to {_MAX_PAGE}")
    assert got == want, f"maxResults={_MAX_PAGE + 1} gave {got!r}"

    deadline = time.monotonic() + max(20.0, min(120.0, ctx.time_left() - 60))
    while True:
        _, at_limit = _walk(br, _MAX_PAGE, pid)
        if at_limit is not None or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert at_limit is not None, f"maxResults={_MAX_PAGE} paging never reached the new project"
    assert (at_limit["name"], at_limit["status"]) == (made["name"], "active"), (
        f"the summary listed at maxResults={_MAX_PAGE} was {at_limit['name']!r} / {at_limit['status']!r}"
    )

    pages, single = _walk(br, 1, pid)
    assert single is not None, f"maxResults=1 paging over {pages} pages never reached the new project"
    assert single["arn"] == made["arn"], "the summary reached one page at a time carries another ARN"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
