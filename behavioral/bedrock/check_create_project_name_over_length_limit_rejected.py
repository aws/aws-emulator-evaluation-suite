"""create-project-name-over-length-limit-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-project-name-over-length-limit-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

_NAME_MAX = 127
_LENGTH_MESSAGE = (
    "1 validation error detected: Value at 'name' failed to satisfy constraint: "
    "Member must have length less than or equal to 127"
)
_PROJECT_ID = re.compile(r"^proj_[a-zA-Z0-9_-]{1,59}$")
_MARKER = [{"key": "sim2real", "value": "project-name-length"}]


def _sized(stem: str, filler: str, length: int) -> str:
    """``stem`` padded with ``filler`` to exactly ``length`` characters."""
    assert len(stem) < length, f"name stem is already {len(stem)} characters"
    return stem + filler * (length - len(stem))


def _refusal(fn) -> tuple[str, str, int]:
    """Code, message and HTTP status of the refusal ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"expected the call to be refused, but it succeeded with status {result.get('status')!r}")


def _names_listed(bedrock) -> list[str]:
    """Display names of every project the account lists, active or archived."""
    names: list[str] = []
    token = None
    while True:
        page = bedrock.list_projects(**({"nextToken": token} if token else {}))
        names += [p["name"] for p in page.get("projectSummaries", [])]
        token = page.get("nextToken")
        if not token:
            return names


def _archive_project(bedrock, project_id: str) -> None:
    """Archive ``project_id`` unless it already is, then confirm it reads archived."""
    if bedrock.get_project(projectIdentifier=project_id)["status"] != "archived":
        bedrock.archive_project(projectIdentifier=project_id)
    status = bedrock.get_project(projectIdentifier=project_id)["status"]
    if status != "archived":
        raise RuntimeError(f"project still reads {status!r} after ArchiveProject")


def _create(ctx, bedrock, name: str) -> dict:
    """CreateProject with its archive registered at once, so an accepted create never lingers."""
    project = bedrock.create_project(name=name, tags=_MARKER)
    ctx.on_cleanup(lambda pid=project["id"]: _archive_project(bedrock, pid))
    return project


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateProject refuses a 128-character name with ValidationException and creates nothing, while a
    127-character name is accepted and reads back whole on an active project.
    """
    bedrock = ctx.client("bedrock")
    stem = ctx.unique_name("sim2real-behav-projname-")
    over = _sized(stem, "o", _NAME_MAX + 1)
    at_limit = _sized(stem, "k", _NAME_MAX)

    got = _refusal(lambda: _create(ctx, bedrock, over))
    assert got == ("ValidationException", _LENGTH_MESSAGE, 400), (
        f"CreateProject with a {len(over)}-character name answered {got!r}"
    )
    assert over not in _names_listed(bedrock), "the refused CreateProject still left a project under that name"

    made = _create(ctx, bedrock, at_limit)
    assert _PROJECT_ID.match(made["id"]), f"project id {made['id']!r} is not a proj_ id"
    arn_shape = rf"^arn:aws(-[a-z]+)*:bedrock:{re.escape(ctx.region)}:[0-9]{{12}}:project/{re.escape(made['id'])}$"
    assert re.match(arn_shape, made["arn"]), f"project ARN {made['arn']!r} does not name project {made['id']!r}"
    assert (made["name"], made["status"]) == (at_limit, "active"), (
        f"CreateProject answered a {len(made['name'])}-character name in status {made['status']!r}"
    )

    read = bedrock.get_project(projectIdentifier=made["id"])
    assert (read["id"], read["arn"]) == (made["id"], made["arn"]), (
        f"GetProject answered id {read['id']!r}, ARN {read['arn']!r} for the project just created"
    )
    assert (read["name"], read["status"]) == (at_limit, "active"), (
        f"GetProject read back a {len(read['name'])}-character name in status {read['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
