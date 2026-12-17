"""default-project-retention-storage-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-project-retention-storage-rejected"
GROUP = "projects"
SERVICES = ["bedrock"]

_DEFAULT = "The default project cannot carry a retention storage configuration; the account scope applies."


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Project retention storage is refused for the account's default project, which follows the
    account scope, while the same write to a named project passes input validation and a named
    project and an unknown project id each get their own read answer.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/trusted-access-programs.html
    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_PutProjectDataRetentionStorage.html
    """
    br = ctx.client("bedrock")
    made = br.create_project(
        name=ctx.unique_name("sim2real-retdef-"), tags=[{"key": "sim2real", "value": CHECK}]
    )
    project_id = made["id"]
    ctx.on_cleanup(lambda pid=project_id: _leave_archived(br, pid))

    got = _refusal(
        lambda: br.put_project_data_retention_storage(
            projectIdentifier="default", modelProvider="anthropic", storageDestination="amazon_managed"
        )
    )
    assert got == ("ValidationException", _DEFAULT), f"writing storage for the default project gave {got!r}"

    ctx.on_cleanup(
        lambda: br.delete_project_data_retention_storage(projectIdentifier=project_id, modelProvider="anthropic")
    )
    twin = _answer(
        lambda: br.put_project_data_retention_storage(
            projectIdentifier=project_id, modelProvider="anthropic", storageDestination="amazon_managed"
        )
    )
    assert twin[0] != "ValidationException", (
        f"the same write to the named project failed validation: {twin!r}"
    )

    read = _refusal(
        lambda: br.get_project_data_retention_storage(projectIdentifier="default", modelProvider="anthropic")
    )
    assert read == ("ValidationException", _DEFAULT), f"reading storage of the default project gave {read!r}"

    named = _refusal(
        lambda: br.get_project_data_retention_storage(projectIdentifier=project_id, modelProvider="anthropic")
    )
    assert named == (
        "ResourceNotFoundException", "No retention storage configuration exists for this scope and provider."
    ), f"reading the named project's unset storage gave {named!r}"

    unknown = "proj_" + secrets.token_hex(10)
    missing = _refusal(
        lambda: br.get_project_data_retention_storage(projectIdentifier=unknown, modelProvider="anthropic")
    )
    assert missing == ("ResourceNotFoundException", "The requested project was not found."), (
        f"reading storage of a project id that was never created gave {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
