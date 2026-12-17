"""project-rename-and-archive-reflected-in-get-and-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "project-rename-and-archive-reflected-in-get-and-list"
GROUP = "projects"
SERVICES = ["bedrock"]


def _archive_if_active(br, project_id: str) -> None:
    """Archive is the only end state a project has; skip the call once it is already archived."""
    try:
        status = br.get_project(projectIdentifier=project_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status != "archived":
        br.archive_project(projectIdentifier=project_id)


def _listed(br, project_id: str, **filters) -> list[dict]:
    """Every ListProjects summary carrying ``project_id``, following nextToken to the end."""
    found, token = [], None
    for _ in range(50):
        kwargs = dict(filters, maxResults=100)
        if token:
            kwargs["nextToken"] = token
        page = br.list_projects(**kwargs)
        found += [p for p in page["projectSummaries"] if p["id"] == project_id]
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListProjects kept returning a nextToken after 50 pages")


def _await_listed(ctx, br, project_id: str, done, **filters) -> list[dict]:
    """Poll ListProjects until ``done(summaries)`` holds; the listing may trail the write."""
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60))
    while True:
        summaries = _listed(br, project_id, **filters)
        if done(summaries) or time.monotonic() > deadline:
            return summaries
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A named project starts active, a rename and retention change show on Get and List, and
    ArchiveProject moves it to archived with archivedAt set while it still lists under that status.
    """
    br = ctx.client("bedrock")
    first_name = ctx.unique_name("sim2real-proj-")
    second_name = ctx.unique_name("sim2real-proj-renamed-")

    created = br.create_project(name=first_name, tags=[{"key": "sim2real", "value": CHECK}])
    project_id = created["id"]
    ctx.on_cleanup(lambda pid=project_id: _archive_if_active(br, pid))

    assert re.fullmatch(r"proj_[A-Za-z0-9_-]+", project_id), (
        f"a named project's id should start with proj_; got {project_id!r}"
    )
    arn_pattern = (
        rf"arn:aws(-[^:]+)?:bedrock:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":project/{re.escape(project_id)}"
    )
    assert re.fullmatch(arn_pattern, created["arn"]), (
        f"CreateProject arn does not name this Region, account and id: {created['arn']!r}"
    )
    assert created["name"] == first_name, f"name echoed as {created['name']!r}"
    assert created["status"] == "active", f"a new project is {created['status']!r}, not active"
    assert "archivedAt" not in created, f"a new project carries archivedAt {created['archivedAt']!r}"
    assert created["dataRetention"] == {"mode": "inherit"}, (
        f"a project created without dataRetention reports {created['dataRetention']!r}"
    )

    by_id = br.get_project(projectIdentifier=project_id)
    by_arn = br.get_project(projectIdentifier=created["arn"])
    for label, got in (("id", by_id), ("ARN", by_arn)):
        seen = (got["id"], got["arn"], got["name"], got["status"], got["createdAt"])
        want = (project_id, created["arn"], first_name, "active", created["createdAt"])
        assert seen == want, f"GetProject by {label} returned {seen!r}, expected {want!r}"

    active = _await_listed(ctx, br, project_id, bool, statusFilter="active")
    assert [p["name"] for p in active] == [first_name], (
        f"ListProjects(statusFilter=active) holds the project as {active!r}"
    )

    renamed = br.update_project(projectIdentifier=project_id, name=second_name)
    assert (renamed["id"], renamed["name"], renamed["dataRetention"]) == (
        project_id, second_name, {"mode": "inherit"},
    ), f"renaming the project returned {renamed!r}"
    retained = br.update_project(projectIdentifier=project_id, dataRetention={"mode": "none"})
    assert (retained["name"], retained["dataRetention"]) == (second_name, {"mode": "none"}), (
        f"setting dataRetention returned {retained!r}"
    )
    reread = br.get_project(projectIdentifier=project_id)
    assert (reread["name"], reread["dataRetention"], reread["status"]) == (
        second_name, {"mode": "none"}, "active",
    ), f"GetProject after the update returned {reread!r}"

    updated_row = [(second_name, {"mode": "none"})]
    relisted = _await_listed(
        ctx, br, project_id,
        lambda found: [(p["name"], p["dataRetention"]) for p in found] == updated_row,
        statusFilter="active",
    )
    assert [(p["name"], p["dataRetention"]) for p in relisted] == updated_row, (
        f"ListProjects(statusFilter=active) after the update holds the project as {relisted!r}"
    )

    archived = br.archive_project(projectIdentifier=project_id)
    assert (archived["id"], archived["status"]) == (project_id, "archived"), (
        f"ArchiveProject returned id/status {(archived['id'], archived['status'])!r}"
    )
    assert archived.get("archivedAt") and archived["archivedAt"] >= created["createdAt"], (
        f"archivedAt {archived.get('archivedAt')!r} is missing or before createdAt"
    )

    final = br.get_project(projectIdentifier=project_id)
    assert (final["status"], final["name"], final["archivedAt"]) == (
        "archived", second_name, archived["archivedAt"],
    ), f"GetProject after the archive returned {final!r}"

    in_archived = _await_listed(ctx, br, project_id, bool, statusFilter="archived")
    assert [(p["status"], p["name"]) for p in in_archived] == [("archived", second_name)], (
        f"ListProjects(statusFilter=archived) holds the project as {in_archived!r}"
    )
    still_active = _await_listed(
        ctx, br, project_id, lambda found: not found, statusFilter="active"
    )
    assert still_active == [], f"the archived project still lists as active: {still_active!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
