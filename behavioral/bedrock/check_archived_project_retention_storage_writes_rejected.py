"""archived-project-retention-storage-writes-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "archived-project-retention-storage-writes-rejected"
GROUP = "projects"
SERVICES = ["bedrock"]

_ARCHIVED = "cannot update an archived project"
_UNSET = "No retention storage configuration exists for this scope and provider."


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {answer!r}")


def _answer(fn) -> tuple[str, str]:
    """("accepted", "") when ``fn`` succeeds, else the (code, message) of its ClientError."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return "accepted", ""


def _leave_archived(br, project_id: str) -> None:
    """Archive the project unless it already is: archiving is a project's only end state."""
    try:
        state = br.get_project(projectIdentifier=project_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if state != "archived":
        br.archive_project(projectIdentifier=project_id)


def _new_project(ctx, br, label: str) -> str:
    made = br.create_project(
        name=ctx.unique_name(f"sim2real-{label}-"), tags=[{"key": "sim2real", "value": CHECK}]
    )
    project_id = made["id"]
    ctx.on_cleanup(lambda pid=project_id: _leave_archived(br, pid))
    return project_id


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once a project is archived, deleting or writing its retention storage is refused as an
    update to an archived project, while an active twin accepts the same delete, its same write
    passes input validation, and the archived project's retention storage stays readable.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_PutProjectDataRetentionStorage.html
    """
    br = ctx.client("bedrock")
    twin = _new_project(ctx, br, "retarc-twin")
    target = _new_project(ctx, br, "retarc")

    for pid in (twin, target):
        br.delete_project_data_retention_storage(projectIdentifier=pid, modelProvider="anthropic")

    archived = br.archive_project(projectIdentifier=target)
    assert archived["status"] == "archived", f"ArchiveProject left status {archived['status']!r}"

    dropped = _refusal(
        lambda: br.delete_project_data_retention_storage(projectIdentifier=target, modelProvider="anthropic")
    )
    assert dropped == ("ValidationException", _ARCHIVED), (
        f"deleting retention storage of the archived project gave {dropped!r}"
    )
    written = _refusal(
        lambda: br.put_project_data_retention_storage(
            projectIdentifier=target, modelProvider="anthropic", storageDestination="amazon_managed"
        )
    )
    assert written == ("ValidationException", _ARCHIVED), (
        f"writing retention storage on the archived project gave {written!r}"
    )

    read = _refusal(
        lambda: br.get_project_data_retention_storage(projectIdentifier=target, modelProvider="anthropic")
    )
    assert read == ("ResourceNotFoundException", _UNSET), (
        f"reading the archived project's unset retention storage gave {read!r}"
    )
    state = br.get_project(projectIdentifier=target)["status"]
    assert state == "archived", f"after the refused writes the project reads {state!r}"

    control = br.delete_project_data_retention_storage(projectIdentifier=twin, modelProvider="anthropic")
    control.pop("ResponseMetadata", None)
    assert control == {}, f"the same delete on the active twin answered {control!r}"
    ctx.on_cleanup(
        lambda: br.delete_project_data_retention_storage(projectIdentifier=twin, modelProvider="anthropic")
    )
    twin_write = _answer(
        lambda: br.put_project_data_retention_storage(
            projectIdentifier=twin, modelProvider="anthropic", storageDestination="amazon_managed"
        )
    )
    assert twin_write[0] != "ValidationException", (
        f"the same write on the active twin failed validation: {twin_write!r}"
    )
    twin_state = br.get_project(projectIdentifier=twin)["status"]
    assert twin_state == "active", f"the twin project reads {twin_state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
