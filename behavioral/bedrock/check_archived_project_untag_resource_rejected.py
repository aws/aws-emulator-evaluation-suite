"""archived-project-untag-resource-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "archived-project-untag-resource-rejected"
GROUP = "tagging"
SERVICES = ["bedrock"]


def _tags_of(bedrock, arn: str) -> dict:
    return {t["key"]: t["value"] for t in bedrock.list_tags_for_resource(resourceARN=arn)["tags"]}


def _await_tags(ctx, bedrock, arn: str, expected: dict) -> None:
    """Poll ListTagsForResource until it reads ``expected``."""
    limit = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 60.0))
    seen = _tags_of(bedrock, arn)
    while seen != expected:
        if time.monotonic() > limit:
            raise AssertionError(f"ListTagsForResource read {seen!r}, waiting for {expected!r}")
        time.sleep(2)
        seen = _tags_of(bedrock, arn)


def _refusal(fn):
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted: {answer!r}")


def _ensure_archived(bedrock, project_id: str) -> None:
    """A project has no delete; archiving is its terminal cleanup."""
    if bedrock.get_project(projectIdentifier=project_id)["status"] != "archived":
        bedrock.archive_project(projectIdentifier=project_id)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An archived project refuses UntagResource, which succeeded on it while active, and its
    remaining tags stay as they were.
    """
    bedrock = ctx.client("bedrock")
    title = ctx.unique_name("sim2real-archived-")
    start = {"sim2real": CHECK, "owner": "ops", "tier": "gold"}

    made = bedrock.create_project(name=title, tags=[{"key": k, "value": v} for k, v in start.items()])
    pid = made["id"]
    ctx.on_cleanup(lambda p=pid: _ensure_archived(bedrock, p))
    assert pid.startswith("proj_") and len(pid) == 25, f"CreateProject returned id {pid!r}"
    arn = made["arn"]
    assert arn.endswith(f":project/{pid}"), f"CreateProject ARN {arn!r} does not end in the id"

    # Positive control: the same call shape succeeds while the project is active.
    bedrock.untag_resource(resourceARN=arn, tagKeys=["owner"])
    _await_tags(ctx, bedrock, arn, {"sim2real": CHECK, "tier": "gold"})

    closed = bedrock.archive_project(projectIdentifier=pid)
    assert closed["status"] == "archived", f"ArchiveProject answered status {closed['status']!r}"

    refused = _refusal(lambda: bedrock.untag_resource(resourceARN=arn, tagKeys=["tier"]))
    assert refused == ("ValidationException", "cannot modify tags of an archived project"), (
        f"untag on an archived project answered {refused!r}"
    )

    _await_tags(ctx, bedrock, arn, {"sim2real": CHECK, "tier": "gold"})
    after = bedrock.get_project(projectIdentifier=pid)
    assert after["status"] == "archived", f"the refused untag left status {after['status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
