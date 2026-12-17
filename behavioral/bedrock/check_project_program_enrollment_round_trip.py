"""project-program-enrollment-round-trip."""
from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = 'project-program-enrollment-round-trip'
GROUP = 'projects'
SERVICES = ['bedrock']

PROGRAM = "anthropic-edc"
_PROJECT_ID = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


def _enrollment(br, project_id: str) -> dict:
    out = br.get_trusted_access_program_project_enrollment(
        programIdentifier=PROGRAM, projectIdentifier=project_id
    )
    out.pop("ResponseMetadata", None)
    return out


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A new project reads its program enrollment as inherit without updatedAt; an opt-out and a
    return to inherit written to it each read back with updatedAt, and the project stays active.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/trusted-access-programs.html
    """
    br = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-behav-bedrock-enr-")

    created = br.create_project(name=name, tags=[{"key": "sim2real", "value": CHECK}])
    project_id = created["id"]
    ctx.on_cleanup(lambda pid=project_id: br.archive_project(projectIdentifier=pid))

    assert _PROJECT_ID.match(project_id), f"project id has shape {len(project_id)} chars, not the model's"
    arn_shape = rf"^arn:aws[a-z-]*:bedrock:{re.escape(ctx.region)}:\d{{12}}:project/{re.escape(project_id)}$"
    assert re.match(arn_shape, created["arn"]), "project ARN does not name the Region and the new id"
    assert created["name"] == name, f"CreateProject echoed name {created['name']!r}, expected {name!r}"
    assert created["status"] == "active", f"a new project has status {created['status']!r}"

    fresh = _enrollment(br, project_id)
    assert fresh == {"optIn": "inherit"}, (
        f"a project with no stored enrollment read {fresh!r}, expected inherit without updatedAt"
    )

    put = br.put_trusted_access_program_project_enrollment(
        programIdentifier=PROGRAM, projectIdentifier=project_id, optIn="disabled"
    )
    assert put["optIn"] == "disabled", f"PutTrustedAccessProgramProjectEnrollment returned {put['optIn']!r}"
    assert "updatedAt" in put, f"the opt-out answer carries no updatedAt: {sorted(put)!r}"

    stored = _enrollment(br, project_id)
    assert stored.get("optIn") == "disabled", f"after opting the project out it read {stored!r}"
    assert "updatedAt" in stored, f"a stored opt-out reads without updatedAt: {stored!r}"

    br.put_trusted_access_program_project_enrollment(
        programIdentifier=PROGRAM, projectIdentifier=project_id, optIn="inherit"
    )
    back = _enrollment(br, project_id)
    assert back.get("optIn") == "inherit", f"after returning to inherit it read {back!r}"
    assert "updatedAt" in back, f"an explicitly stored inherit reads without updatedAt: {back!r}"
    assert back["updatedAt"] >= stored["updatedAt"], "the inherit write moved updatedAt backwards"

    got = br.get_project(projectIdentifier=project_id)
    assert got["id"] == project_id and got["name"] == name, "GetProject names a different project"
    assert got["status"] == "active", f"an enrollment change moved the project to {got['status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
