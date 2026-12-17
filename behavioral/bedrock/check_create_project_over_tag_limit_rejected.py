"""create-project-over-tag-limit-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-project-over-tag-limit-rejected"
GROUP = "tagging"
SERVICES = ["bedrock"]

_TAG_LIMIT = 50
_CREATE_MESSAGE = "You can assign a maximum of 50 tags to a resource"
_TAG_MESSAGE = "The resultant tag set must not have more than 50 user tags."
_PROJECT_ID = re.compile(r"^proj_[a-zA-Z0-9_-]+$")


def _tag_set(count: int) -> list[dict[str, str]]:
    """``count`` distinct tags, the first one the cleanup marker."""
    tag_list = [{"key": "sim2real", "value": "project-tag-limit"}]
    tag_list += [{"key": f"cost-unit-{n:02d}", "value": f"bucket-{n:02d}"} for n in range(1, count)]
    return tag_list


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
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _projects_named(bedrock, name: str) -> list[str]:
    """Ids of every project, active or archived, whose display name is ``name``."""
    found: list[str] = []
    token = None
    while True:
        page = bedrock.list_projects(**({"nextToken": token} if token else {}))
        found += [p["id"] for p in page.get("projectSummaries", []) if p["name"] == name]
        token = page.get("nextToken")
        if not token:
            return found


def _archive(bedrock, project_id: str) -> None:
    """Archive ``project_id``; an already archived project is left as it is."""
    status = bedrock.get_project(projectIdentifier=project_id)["status"]
    if status != "archived":
        bedrock.archive_project(projectIdentifier=project_id)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateProject with 51 tags is refused with TooManyTagsException and creates no project, while
    50 tags are accepted and all read back; a TagResource adding a 51st key to it is refused too.
    """
    bedrock = ctx.client("bedrock")
    refused_name = ctx.unique_name("sim2real-behav-projtags-over-")
    kept_name = ctx.unique_name("sim2real-behav-projtags-")

    over = _tag_set(_TAG_LIMIT + 1)
    got = _refusal(lambda: _create_and_track(ctx, bedrock, refused_name, over))
    assert got == ("TooManyTagsException", _CREATE_MESSAGE, 400), (
        f"CreateProject with {len(over)} tags answered {got!r}"
    )
    stray = _projects_named(bedrock, refused_name)
    assert stray == [], f"the refused CreateProject still left project(s) {len(stray)} named as sent"

    at_limit = _tag_set(_TAG_LIMIT)
    project = _create_and_track(ctx, bedrock, kept_name, at_limit)
    assert _PROJECT_ID.match(project["id"]), f"project id {project['id']!r} is not proj_-prefixed"
    arn_shape = rf"^arn:aws(-[^:]+)?:bedrock:{re.escape(ctx.region)}:{re.escape(ctx.account)}:project/"
    assert re.match(arn_shape + re.escape(project["id"]) + "$", project["arn"]), (
        f"project ARN {project['arn']!r} does not name project {project['id']!r} in {ctx.region} of the caller's account"
    )
    assert project["status"] == "active", f"a new project's status was {project['status']!r}"

    listed = bedrock.list_tags_for_resource(resourceARN=project["arn"])["tags"]
    expected = {t["key"]: t["value"] for t in at_limit}
    assert {t["key"]: t["value"] for t in listed} == expected and len(listed) == _TAG_LIMIT, (
        f"a project created with {_TAG_LIMIT} tags lists {len(listed)}: {sorted(t['key'] for t in listed)!r}"
    )

    extra = [{"key": "cost-unit-extra", "value": "bucket-extra"}]
    got = _refusal(lambda: bedrock.tag_resource(resourceARN=project["arn"], tags=extra))
    assert got == ("TooManyTagsException", _TAG_MESSAGE, 400), (
        f"TagResource of a 51st key on a project holding {_TAG_LIMIT} tags answered {got!r}"
    )
    after = bedrock.list_tags_for_resource(resourceARN=project["arn"])["tags"]
    assert {t["key"]: t["value"] for t in after} == expected, (
        f"the refused TagResource changed the tag set to {sorted(t['key'] for t in after)!r}"
    )


def _create_and_track(ctx, bedrock, name: str, tag_list: list[dict[str, str]]) -> dict:
    """CreateProject, with its archive registered at once in case it succeeds."""
    project = bedrock.create_project(name=name, tags=tag_list)
    ctx.on_cleanup(lambda pid=project["id"]: _archive(bedrock, pid))
    return project


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
