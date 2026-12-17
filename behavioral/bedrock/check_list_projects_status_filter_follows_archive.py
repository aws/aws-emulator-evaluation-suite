"""list-projects-status-filter-follows-archive."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-projects-status-filter-follows-archive"
GROUP = "projects"
SERVICES = ["bedrock"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _find(br, pid: str, status: str | None):
    """The summary for ``pid`` across every page of ListProjects, or None."""
    kwargs = {"maxResults": 100}
    if status:
        kwargs["statusFilter"] = status
    for page in br.get_paginator("list_projects").paginate(**kwargs):
        for summary in page["projectSummaries"]:
            if status:
                assert summary["status"] == status, (
                    f"statusFilter={status} returned a project in status {summary['status']!r}"
                )
            if summary["id"] == pid:
                return summary
    return None


def _until(ctx, what: str, probe):
    """Re-read until ``probe()`` is truthy, inside the check's remaining time."""
    deadline = time.monotonic() + max(20.0, min(120.0, ctx.time_left() - 30))
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListProjects shows a new project under statusFilter active and no filter, not under
    archived; once archived it leaves the active listing and appears under archived.
    """
    br = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-behav-bedrock-")
    made = br.create_project(name=name, tags=[{"key": "sim2real", "value": CHECK}])
    pid = made["id"]
    ctx.on_cleanup(_teardown(lambda p=pid: br.archive_project(projectIdentifier=p),
                             "ResourceNotFoundException"))

    active = _until(ctx, "the new project in the active listing", lambda: _find(br, pid, "active"))
    assert (active["name"], active["arn"], active["status"]) == (name, made["arn"], "active"), (
        f"active listing summary was {active!r}"
    )
    assert active["dataRetention"] == {"mode": "inherit"}, f"summary retention {active['dataRetention']!r}"
    unfiltered = _find(br, pid, None)
    assert unfiltered is not None, "the project is missing from an unfiltered ListProjects"
    assert unfiltered["status"] == "active", f"unfiltered summary status {unfiltered['status']!r}"
    early = _find(br, pid, "archived")
    assert early is None, f"an active project was listed under statusFilter=archived: {early!r}"

    br.archive_project(projectIdentifier=pid)
    archived = _until(ctx, "the project in the archived listing", lambda: _find(br, pid, "archived"))
    assert archived["status"] == "archived", f"archived summary status {archived['status']!r}"
    assert "archivedAt" in archived, f"archived summary has no archivedAt: {sorted(archived)!r}"
    _until(ctx, "the project to leave the active listing", lambda: _find(br, pid, "active") is None)
    still = _find(br, pid, None)
    assert still is not None and still["status"] == "archived", (
        f"an archived project should still list unfiltered as archived, got {still!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
