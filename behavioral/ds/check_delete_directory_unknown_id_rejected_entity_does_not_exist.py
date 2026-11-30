"""delete-directory-unknown-id-rejected-entity-does-not-exist."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "delete-directory-unknown-id-rejected-entity-does-not-exist"
GROUP = "directory-lookup"
SERVICES = ["ds"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteDirectory on an unknown id is refused EntityDoesNotExistException, not a no-op success.

    ResetUserPassword on the same id gets the same not-found code -- a caller retrying across DS
    APIs must not see one operation mask a missing directory as success while another does not.
    """
    ds = ctx.client("ds")
    missing = _unknown_directory_id()
    expected_message = f"Directory: '{missing}' does not exist."

    code, msg, request_id = _error(lambda: ds.delete_directory(DirectoryId=missing))
    assert code == "EntityDoesNotExistException", (
        f"DeleteDirectory on an unknown id should be refused EntityDoesNotExistException, got "
        f"{code!r}: {msg}"
    )
    assert msg == f"{expected_message} : RequestId: {request_id}", (
        f"DeleteDirectory's refusal should name the id it could not find, got {msg!r}"
    )

    control, control_msg, control_request_id = _error(lambda: ds.reset_user_password(
        DirectoryId=missing, UserName="Admin", NewPassword="Sim2Real-Other-Passw0rd!"))
    assert control == "EntityDoesNotExistException", (
        f"control: ResetUserPassword on the same id should be refused EntityDoesNotExistException, "
        f"got {control!r}"
    )
    assert control_msg == f"{expected_message} : RequestId: {control_request_id}", (
        f"ResetUserPassword's refusal should name the same id, got {control_msg!r}"
    )


def _error(fn) -> tuple[str, str, str]:
    """(code, message, request_id) fn() raises; RAISES when the call succeeds, never returns a sentinel."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
            exc.response.get("ResponseMetadata", {}).get("RequestId", ""),
        )
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _unknown_directory_id() -> str:
    """A well-formed id (``^d-[0-9a-f]{10}$``) no directory carries: random, so never a real one."""
    import uuid

    return "d-" + uuid.uuid4().hex[:10]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
