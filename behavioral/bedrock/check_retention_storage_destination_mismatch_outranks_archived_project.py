"""retention-storage-destination-mismatch-outranks-archived-project."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retention-storage-destination-mismatch-outranks-archived-project"
GROUP = "projects"
SERVICES = ["bedrock"]

KEY_UUID = "11111111-2222-3333-4444-555555555555"
MISMATCH = "storageConfiguration must not be provided when storageDestination is amazon_managed."
MISSING = (
    "storageConfiguration with s3BucketArn, kmsKeyArn, and s3BucketOwner is required "
    "when storageDestination is customer_managed."
)
ARCHIVED = "cannot update an archived project"
ID_SHAPE = r"proj_[a-zA-Z0-9_-]{1,59}"


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, yet it returned {answer!r}")


def _mismatches(br, project_id: str, stray_config: dict) -> dict[str, tuple[str, str]]:
    """Refusals of the two disagreeing writes: amazon_managed with a configuration, customer_managed without."""
    return {
        "stray": _refused(lambda: br.put_project_data_retention_storage(
            projectIdentifier=project_id, modelProvider="anthropic",
            storageDestination="amazon_managed", storageConfiguration=stray_config)),
        "bare": _refused(lambda: br.put_project_data_retention_storage(
            projectIdentifier=project_id, modelProvider="openai", storageDestination="customer_managed")),
    }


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


@tags("axis:precedence", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A retention storage write whose destination and configuration disagree is refused for the
    mismatch both before and after the project is archived, not for the archived state (the losing
    refusal), which a well-formed write on the archived project meets.
    """
    br = ctx.client("bedrock")
    bucket = ctx.unique_name("sim2real-behav-unused-")
    stray_config = {
        "kmsKeyArn": f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{KEY_UUID}",
        "s3BucketArn": f"arn:aws:s3:::{bucket}",
        "s3BucketOwner": ctx.account,
    }
    made = br.create_project(
        name=ctx.unique_name("sim2real-behav-bedrock-prec-"), tags=[{"key": "sim2real", "value": CHECK}]
    )
    project_id = made["id"]
    ctx.on_cleanup(lambda pid=project_id: _leave_archived(br, pid))
    assert re.fullmatch(ID_SHAPE, project_id), f"CreateProject returned a {len(project_id)}-char id not matching {ID_SHAPE}"

    # The mismatch rule on the active project, before archiving.
    for label, active in _mismatches(br, project_id, stray_config).items():
        expected = MISMATCH if label == "stray" else MISSING
        assert active == ("ValidationException", expected), f"{label} write on the active project gave {active!r}"

    archived = br.archive_project(projectIdentifier=project_id)
    assert archived["status"] == "archived", f"ArchiveProject answered status {archived['status']!r}"

    # Each break alone: the archived state refuses a well-formed write.
    alone = _refused(lambda: br.put_project_data_retention_storage(
        projectIdentifier=project_id, modelProvider="anthropic", storageDestination="amazon_managed"))
    assert alone == ("ValidationException", ARCHIVED), f"a well-formed write on the archived project gave {alone!r}"

    # Both breaks at once: the destination/configuration rule wins, in either direction.
    for label, after in _mismatches(br, project_id, stray_config).items():
        expected = MISMATCH if label == "stray" else MISSING
        assert after == ("ValidationException", expected), f"{label} write on the archived project gave {after!r}"

    project = br.get_project(projectIdentifier=project_id)
    assert project["status"] == "archived", f"the project reads back as {project['status']!r}"
    for provider in ("anthropic", "openai"):
        record = _refused(lambda p=provider: br.get_project_data_retention_storage(
            projectIdentifier=project_id, modelProvider=p))
        assert record == ("ResourceNotFoundException",
                          "No retention storage configuration exists for this scope and provider."), (
            f"after the refused writes the {provider} record read {record!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
