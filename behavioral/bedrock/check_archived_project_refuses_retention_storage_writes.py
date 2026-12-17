"""archived-project-refuses-retention-storage-writes."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "archived-project-refuses-retention-storage-writes"
GROUP = "projects"
SERVICES = ["bedrock"]

NO_RECORD = "No retention storage configuration exists for this scope and provider."
ARCHIVED = "cannot update an archived project"
ID_SHAPE = r"proj_[a-zA-Z0-9_-]{1,59}"


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, yet it returned {answer!r}")


def _leave_archived(br, project_id: str) -> None:
    """Archive the project unless it is archived already: archiving is its only end state."""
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
    """An absent retention storage record deletes on an active project; once archived, a delete or a
    well-formed write per provider is refused as archived and a read still finds no record. The
    active write is ungraded: its outcome depends on the account's trusted-access eligibility.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_PutProjectDataRetentionStorage.html
    """
    br = ctx.client("bedrock")
    project_name = ctx.unique_name("sim2real-behav-bedrock-arch-drs-")
    made = br.create_project(name=project_name, tags=[{"key": "sim2real", "value": CHECK}])
    project_id = made["id"]
    ctx.on_cleanup(lambda pid=project_id: _leave_archived(br, pid))
    assert re.fullmatch(ID_SHAPE, project_id), f"CreateProject returned a {len(project_id)}-char id not matching {ID_SHAPE}"
    arn_shape = rf"arn:aws[a-z-]*:bedrock:{re.escape(ctx.region)}:{ctx.account}:project/{re.escape(project_id)}"
    assert re.fullmatch(arn_shape, made["arn"]), (
        "CreateProject returned an ARN that does not name the new project in this account and Region"
    )
    assert made["status"] == "active", f"a new project starts as {made['status']!r}, expected 'active'"

    # Control on the active project, per provider: deleting a record that was never stored succeeds,
    # and the record still reads as absent.
    for provider in ("anthropic", "openai"):
        cleared = br.delete_project_data_retention_storage(projectIdentifier=project_id, modelProvider=provider)
        status = cleared["ResponseMetadata"]["HTTPStatusCode"]
        assert status == 200, f"deleting the active project's absent {provider} record answered HTTP {status}"
        before = _refused(lambda p=provider: br.get_project_data_retention_storage(
            projectIdentifier=project_id, modelProvider=p))
        assert before == ("ResourceNotFoundException", NO_RECORD), (
            f"reading the active project's absent {provider} record gave {before!r}"
        )

    archived = br.archive_project(projectIdentifier=project_id)
    assert archived["status"] == "archived", f"ArchiveProject answered status {archived['status']!r}"

    for provider in ("anthropic", "openai"):
        deleted = _refused(lambda p=provider: br.delete_project_data_retention_storage(
            projectIdentifier=project_id, modelProvider=p))
        assert deleted == ("ValidationException", ARCHIVED), (
            f"deleting {provider} retention storage on the archived project gave {deleted!r}"
        )
        written = _refused(lambda p=provider: br.put_project_data_retention_storage(
            projectIdentifier=project_id, modelProvider=p, storageDestination="amazon_managed"))
        assert written == ("ValidationException", ARCHIVED), (
            f"writing {provider} retention storage on the archived project gave {written!r}"
        )

    for provider in ("anthropic", "openai"):
        after = _refused(lambda p=provider: br.get_project_data_retention_storage(
            projectIdentifier=project_id, modelProvider=p))
        assert after == ("ResourceNotFoundException", NO_RECORD), (
            f"reading the archived project's {provider} record gave {after!r}"
        )

    project = br.get_project(projectIdentifier=project_id)
    assert (project["status"], project["name"]) == ("archived", project_name), (
        f"GetProject after the refused writes shows {(project['status'], project['name'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
