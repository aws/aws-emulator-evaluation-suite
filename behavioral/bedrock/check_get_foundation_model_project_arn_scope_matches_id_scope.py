"""get-foundation-model-project-arn-scope-matches-id-scope."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-foundation-model-project-arn-scope-matches-id-scope"
GROUP = "projects"
SERVICES = ["bedrock"]

_MODEL = "amazon.nova-micro-v1:0"


def _archive_unless_archived(bedrock, project_id: str) -> None:
    """Projects cannot be deleted; the end state is archived."""
    try:
        current = bedrock.get_project(projectIdentifier=project_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if current != "archived":
        bedrock.archive_project(projectIdentifier=project_id)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetFoundationModel accepts a project of the caller by its ARN as well as by its id, and both
    scopes return the same model details as the unscoped read; GetProject by that ARN answers the
    same project id with status active.
    """
    bedrock = ctx.client("bedrock")
    created = bedrock.create_project(
        name=ctx.unique_name("sim2real-fm-arnscope-"), tags=[{"key": "sim2real", "value": CHECK}]
    )
    project_id, project_arn = created["id"], created["arn"]
    ctx.on_cleanup(lambda pid=project_id: _archive_unless_archived(bedrock, pid))
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", project_id), f"project id has the form {project_id!r}"
    # The account field of a project ARN is not asserted to be the caller's account.
    assert re.fullmatch(
        rf"arn:aws(-[a-z]+)*:bedrock:{re.escape(ctx.region)}:[0-9]{{12}}:project/{re.escape(project_id)}",
        project_arn,
    ), f"CreateProject returned a {len(project_arn)}-char ARN not shaped as this project's ARN"

    plain = bedrock.get_foundation_model(modelIdentifier=_MODEL)["modelDetails"]
    via_id = bedrock.get_foundation_model(
        modelIdentifier=_MODEL, projectIdentifier=project_id
    )["modelDetails"]
    via_arn = bedrock.get_foundation_model(
        modelIdentifier=_MODEL, projectIdentifier=project_arn
    )["modelDetails"]

    assert plain["modelId"] == _MODEL, f"the unscoped read answered {plain['modelId']!r}"
    assert via_id == plain, f"the id-scoped read differs from the unscoped one: {via_id!r}"
    assert via_arn == via_id, f"the ARN-scoped read differs from the id-scoped one: {via_arn!r}"

    project = bedrock.get_project(projectIdentifier=project_arn)
    assert (project["id"], project["status"]) == (project_id, "active"), (
        f"GetProject by ARN answered {(project['id'] == project_id, project['status'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
