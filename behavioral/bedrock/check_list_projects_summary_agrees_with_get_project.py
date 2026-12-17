"""list-projects-summary-agrees-with-get-project."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-projects-summary-agrees-with-get-project"
GROUP = "projects"
SERVICES = ["bedrock"]

_SHARED = ("archivedAt", "arn", "createdAt", "dataRetention", "id", "name", "status")


def _archive_unless_archived(br, pid: str) -> None:
    """A project is never deleted; archiving it is its end state."""
    try:
        if br.get_project(projectIdentifier=pid)["status"] == "archived":
            return
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    br.archive_project(projectIdentifier=pid)


def _summary(br, pid: str, status: str) -> list[dict]:
    """The ListProjects rows for ``pid`` under ``statusFilter=status``, across all pages."""
    rows, token = [], None
    for _ in range(40):
        kwargs = {"statusFilter": status, "maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = br.list_projects(**kwargs)
        rows += [p for p in page["projectSummaries"] if p["id"] == pid]
        token = page.get("nextToken")
        if not token:
            return rows
    raise AssertionError("ListProjects still returned a nextToken after 40 pages")


def _shared(view: dict) -> dict:
    """The fields ListProjects and GetProject both define, absent ones left out."""
    return {k: view[k] for k in _SHARED if k in view}


def _agrees(ctx, br, pid: str, status: str) -> tuple[dict, list[dict]]:
    """Poll until the one listed row for ``pid`` equals GetProject on every shared field."""
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60))
    while True:
        got = _shared(br.get_project(projectIdentifier=pid))
        rows = [_shared(r) for r in _summary(br, pid, status)]
        if rows == [got] or time.monotonic() > deadline:
            return got, rows
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For an active and an archived project, the ListProjects row and GetProject agree on arn,
    id, name, status, createdAt, archivedAt and dataRetention, so either read can stand in.
    """
    br = ctx.client("bedrock")
    kept = br.create_project(
        name=ctx.unique_name("sim2real-proj-kept-"),
        dataRetention={"mode": "none"},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda p=kept["id"]: _archive_unless_archived(br, p))
    retired = br.create_project(
        name=ctx.unique_name("sim2real-proj-retired-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda p=retired["id"]: _archive_unless_archived(br, p))

    archived = br.archive_project(projectIdentifier=retired["id"])
    assert archived["status"] == "archived", f"ArchiveProject returned status {archived['status']!r}"

    got, rows = _agrees(ctx, br, kept["id"], "active")
    assert rows == [got], f"active project: GetProject {got!r} but ListProjects rows {rows!r}"
    assert (got["status"], got["dataRetention"], "archivedAt" in got) == ("active", {"mode": "none"}, False), (
        f"the active project reads {got!r}"
    )
    assert got["createdAt"] == kept["createdAt"], (
        f"createdAt moved from {kept['createdAt']!r} to {got['createdAt']!r}"
    )

    got, rows = _agrees(ctx, br, retired["id"], "archived")
    assert rows == [got], f"archived project: GetProject {got!r} but ListProjects rows {rows!r}"
    assert (got["status"], got.get("archivedAt"), got["dataRetention"]) == (
        "archived", archived["archivedAt"], {"mode": "inherit"},
    ), f"the archived project reads {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
