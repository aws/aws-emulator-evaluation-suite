"""archived-project-refuses-program-enrollment-write."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'archived-project-refuses-program-enrollment-write'
GROUP = 'projects'
SERVICES = ['bedrock']

PROGRAM = "anthropic-edc"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the write to be refused, but it succeeded: {result!r}")


def _stored(br, project_id: str) -> dict:
    out = br.get_trusted_access_program_project_enrollment(
        programIdentifier=PROGRAM, projectIdentifier=project_id
    )
    out.pop("ResponseMetadata", None)
    return out


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An archived project's program enrollment stays readable, but a write to it is refused
    with ValidationException and the opt-out stored while it was active is kept.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/trusted-access-programs.html
    """
    br = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-behav-bedrock-arc-")

    created = br.create_project(name=name, tags=[{"key": "sim2real", "value": CHECK}])
    project_id = created["id"]
    ctx.on_cleanup(lambda pid=project_id: br.archive_project(projectIdentifier=pid))

    # Positive control: the same write is accepted while the project is active.
    br.put_trusted_access_program_project_enrollment(
        programIdentifier=PROGRAM, projectIdentifier=project_id, optIn="disabled"
    )
    before = _stored(br, project_id)
    assert before.get("optIn") == "disabled", f"the active project's opt-out read back as {before!r}"

    archived = br.archive_project(projectIdentifier=project_id)
    assert archived["status"] == "archived", f"ArchiveProject answered status {archived['status']!r}"
    assert "archivedAt" in archived, f"an archived project carries no archivedAt: {sorted(archived)!r}"
    listed = br.get_project(projectIdentifier=project_id)
    assert listed["status"] == "archived", f"GetProject reads the archived project as {listed['status']!r}"

    got = _refusal(
        lambda: br.put_trusted_access_program_project_enrollment(
            programIdentifier=PROGRAM, projectIdentifier=project_id, optIn="inherit"
        )
    )
    assert got == ("ValidationException", "cannot update an archived project"), (
        f"a write to an archived project was refused with {got!r}"
    )

    after = _stored(br, project_id)
    assert after == before, f"the refused write changed the stored enrollment from {before!r} to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
