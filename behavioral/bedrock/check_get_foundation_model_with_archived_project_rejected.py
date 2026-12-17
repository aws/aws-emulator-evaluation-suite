"""get-foundation-model-with-archived-project-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-foundation-model-with-archived-project-rejected"
GROUP = "projects"
SERVICES = ["bedrock"]

# A public catalog model id, read through the project scope.
_MODEL = "amazon.nova-lite-v1:0"


def _refused(call) -> tuple[str, str]:
    """(code, message) the call is refused with; an answer instead of a refusal fails."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the read was expected to be refused, got {answer!r}")


def _leave_archived(bedrock, project_id: str) -> None:
    """A project is never deleted: archive it unless it already is."""
    try:
        state = bedrock.get_project(projectIdentifier=project_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if state != "archived":
        bedrock.archive_project(projectIdentifier=project_id)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetFoundationModel scoped to an active project of the caller returns the model, and the
    same read scoped to that project once archived is refused with ValidationException, while the
    unscoped read still returns the model.
    """
    bedrock = ctx.client("bedrock")
    made = bedrock.create_project(
        name=ctx.unique_name("sim2real-fm-scope-"), tags=[{"key": "sim2real", "value": CHECK}]
    )
    project_id = made["id"]
    ctx.on_cleanup(lambda pid=project_id: _leave_archived(bedrock, pid))
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", project_id), f"project id has the form {project_id!r}"

    scoped = bedrock.get_foundation_model(modelIdentifier=_MODEL, projectIdentifier=project_id)
    assert scoped["modelDetails"]["modelId"] == _MODEL, (
        f"the read scoped to the active project answered {scoped['modelDetails']['modelId']!r}"
    )

    archived = bedrock.archive_project(projectIdentifier=project_id)
    assert (archived["id"], archived["status"]) == (project_id, "archived"), (
        f"ArchiveProject answered {(archived['id'] == project_id, archived['status'])!r}"
    )

    got = _refused(
        lambda: bedrock.get_foundation_model(modelIdentifier=_MODEL, projectIdentifier=project_id)
    )
    assert got == ("ValidationException", "The requested project is not active."), (
        f"the read scoped to the archived project gave {got!r}"
    )

    state = bedrock.get_project(projectIdentifier=project_id)["status"]
    assert state == "archived", f"GetProject reports the project as {state!r} after the refusal"

    unscoped = bedrock.get_foundation_model(modelIdentifier=_MODEL)
    assert unscoped["modelDetails"]["modelId"] == _MODEL, (
        f"the unscoped read answered {unscoped['modelDetails']['modelId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
