"""update-project-name-with-data-retention-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-project-name-with-data-retention-rejected"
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
    """UpdateProject refuses a rename sent together with dataRetention and changes neither,
    while the same rename and the same retention mode each succeed when sent alone.
    """
    br = ctx.client("bedrock")
    original = ctx.unique_name("sim2real-proj-")
    wanted = ctx.unique_name("sim2real-proj-next-")

    created = br.create_project(name=original, tags=[{"key": "sim2real", "value": CHECK}])
    project_id = created["id"]
    ctx.on_cleanup(lambda pid=project_id: _archive_if_active(br, pid))
    assert re.fullmatch(r"proj_[A-Za-z0-9_-]+", project_id), f"project id {project_id!r}"
    assert created["dataRetention"] == {"mode": "inherit"}, (
        f"a project created without dataRetention reports {created['dataRetention']!r}"
    )

    got = _refusal(lambda: br.update_project(
        projectIdentifier=project_id, name=wanted, dataRetention={"mode": "none"}
    ))
    assert got == ("ValidationException", "'dataRetention' must be set on its own"), (
        f"a rename sent with dataRetention gave {got!r}"
    )
    unchanged = br.get_project(projectIdentifier=project_id)
    assert (unchanged["name"], unchanged["dataRetention"]) == (original, {"mode": "inherit"}), (
        f"after the refused update GetProject shows "
        f"{(unchanged['name'], unchanged['dataRetention'])!r}"
    )

    renamed = br.update_project(projectIdentifier=project_id, name=wanted)
    assert renamed["name"] == wanted, f"the rename alone returned name {renamed['name']!r}"
    retained = br.update_project(projectIdentifier=project_id, dataRetention={"mode": "none"})
    assert retained["dataRetention"] == {"mode": "none"}, (
        f"dataRetention alone returned {retained['dataRetention']!r}"
    )
    final = br.get_project(projectIdentifier=project_id)
    assert (final["name"], final["dataRetention"]) == (wanted, {"mode": "none"}), (
        f"after both single-member updates GetProject shows "
        f"{(final['name'], final['dataRetention'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
