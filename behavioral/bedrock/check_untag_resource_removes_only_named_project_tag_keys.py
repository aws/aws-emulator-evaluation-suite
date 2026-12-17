"""untag-resource-removes-only-named-project-tag-keys."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "untag-resource-removes-only-named-project-tag-keys"
GROUP = "tagging"
SERVICES = ["bedrock"]

_PROJECT_ID = re.compile(r"^proj_[a-z2-7]{20}$")


def _tag_map(bedrock, arn: str) -> dict:
    listed = bedrock.list_tags_for_resource(resourceARN=arn)["tags"]
    return {t["key"]: t["value"] for t in listed}


def _poll_tags(ctx, bedrock, arn: str, want: dict) -> None:
    """Read the resource's tags until they equal ``want``; raise with the last read if they never do."""
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 60.0))
    while True:
        got = _tag_map(bedrock, arn)
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"tags never became {want!r}; last read {got!r}")
        time.sleep(2)


def _project_ids(bedrock, status: str) -> set:
    ids: set = set()
    kwargs = {"statusFilter": status}
    for _ in range(50):
        page = bedrock.list_projects(**kwargs)
        ids.update(p["id"] for p in page["projectSummaries"])
        token = page.get("nextToken")
        if not token:
            return ids
        kwargs["nextToken"] = token
    raise AssertionError("ListProjects kept returning a nextToken after 50 pages")


def _poll_partition(ctx, bedrock, project_id: str, listed: str, unlisted: str) -> None:
    """Poll until the project lists under ``listed`` and is absent from the ``unlisted`` status."""
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 60.0))
    while True:
        seen = (
            project_id in _project_ids(bedrock, listed),
            project_id in _project_ids(bedrock, unlisted),
        )
        if seen == (True, False):
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"project listed under ({listed!r}, {unlisted!r}) read {seen!r}, expected (True, False)"
            )
        time.sleep(2)


def _archive_if_active(bedrock, project_id: str) -> None:
    """Archive is the terminal state of a project; there is no delete."""
    if bedrock.get_project(projectIdentifier=project_id)["status"] != "archived":
        bedrock.archive_project(projectIdentifier=project_id)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UntagResource on a project removes every key it names in one call and leaves the other tags'
    values; the project lists only as active until ArchiveProject, then only as archived.
    """
    bedrock = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-untag-")
    initial = {"sim2real": CHECK, "team": "alpha", "stage": "dev", "owner": "ops"}

    created = bedrock.create_project(
        name=name, tags=[{"key": k, "value": v} for k, v in initial.items()]
    )
    project_id = created["id"]
    ctx.on_cleanup(lambda pid=project_id: _archive_if_active(bedrock, pid))
    assert _PROJECT_ID.match(project_id), f"project id {project_id!r} is not proj_ + 20 base32 chars"
    arn = created["arn"]
    arn_shape = rf"^arn:aws[a-z-]*:bedrock:{re.escape(ctx.region)}:[0-9]{{12}}:project/{project_id}$"
    assert re.match(arn_shape, arn), f"project ARN {arn!r} does not name this Region and the id"
    assert created["name"] == name, f"CreateProject echoed name {created['name']!r}, sent {name!r}"
    assert created["status"] == "active", f"a new project has status {created['status']!r}"
    assert created["dataRetention"] == {"mode": "inherit"}, (
        f"omitted dataRetention came back as {created['dataRetention']!r}, expected mode inherit"
    )
    assert "archivedAt" not in created, f"a new project carries archivedAt {created['archivedAt']!r}"

    _poll_tags(ctx, bedrock, arn, initial)

    untagged = bedrock.untag_resource(resourceARN=arn, tagKeys=["team", "owner"])
    extra = sorted(k for k in untagged if k != "ResponseMetadata")
    assert extra == [], f"UntagResource returned output members {extra!r}; its output is empty"

    _poll_tags(ctx, bedrock, arn, {"sim2real": CHECK, "stage": "dev"})

    got = bedrock.get_project(projectIdentifier=project_id)
    assert (got["id"], got["arn"], got["name"], got["status"]) == (project_id, arn, name, "active"), (
        f"GetProject after the untag read {got['id']!r}, {got['name']!r}, status {got['status']!r}"
    )
    _poll_partition(ctx, bedrock, project_id, "active", "archived")

    archived = bedrock.archive_project(projectIdentifier=project_id)
    assert archived["id"] == project_id, f"ArchiveProject answered for {archived['id']!r}"
    assert archived["status"] == "archived", f"ArchiveProject left status {archived['status']!r}"
    assert "archivedAt" in archived, f"ArchiveProject returned no archivedAt: {sorted(archived)!r}"
    reread = bedrock.get_project(projectIdentifier=project_id)
    assert reread["status"] == "archived", f"GetProject after the archive read {reread['status']!r}"
    _poll_partition(ctx, bedrock, project_id, "archived", "active")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
