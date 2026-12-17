"""archived-project-rejects-update."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "archived-project-rejects-update"
GROUP = "projects"
SERVICES = ["bedrock"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _archive_if_active(br, project_id: str) -> None:
    """Leave the project archived, its only end state."""
    try:
        status = br.get_project(projectIdentifier=project_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status != "archived":
        br.archive_project(projectIdentifier=project_id)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateProject renames an active project but is refused once the project
    is archived, and the archived project keeps the name it had when it was archived.
    """
    br = ctx.client("bedrock")
    original = ctx.unique_name("sim2real-proj-")
    kept = ctx.unique_name("sim2real-proj-kept-")
    refused = ctx.unique_name("sim2real-proj-late-")

    created = br.create_project(name=original, tags=[{"key": "sim2real", "value": CHECK}])
    project_id = created["id"]
    ctx.on_cleanup(lambda pid=project_id: _archive_if_active(br, pid))
    assert re.fullmatch(r"proj_[A-Za-z0-9_-]+", project_id), f"project id {project_id!r}"

    renamed = br.update_project(projectIdentifier=project_id, name=kept)
    assert (renamed["name"], renamed["status"]) == (kept, "active"), (
        f"renaming the active project returned {(renamed['name'], renamed['status'])!r}"
    )

    archived = br.archive_project(projectIdentifier=project_id)
    assert archived["status"] == "archived", f"ArchiveProject left status {archived['status']!r}"

    got = _refusal(lambda: br.update_project(projectIdentifier=project_id, name=refused))
    assert got == ("ValidationException", "cannot update an archived project"), (
        f"renaming the archived project gave {got!r}"
    )

    after = br.get_project(projectIdentifier=project_id)
    assert (after["name"], after["status"]) == (kept, "archived"), (
        f"after the refused rename GetProject shows {(after['name'], after['status'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
