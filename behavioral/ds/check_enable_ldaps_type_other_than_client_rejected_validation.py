"""enable-ldaps-type-other-than-client-rejected-validation."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "enable-ldaps-type-other-than-client-rejected-validation"
GROUP = "ldaps"
SERVICES = ["ds"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """EnableLDAPS's Type enum is one value wide: Type=Server is refused ValidationException
    naming Client as the sole accepted value, before the lookup Type=Client reaches and fails
    on a missing directory."""
    ds = ctx.client("ds")
    missing = _unknown_directory_id()
    code, msg, _ = _error(lambda: ds.enable_ldaps(DirectoryId=missing, Type="Server"))
    assert code == "ValidationException", (
        f"Type=Server should be refused ValidationException by the enum, got {code!r}: {msg}"
    )
    want_enum_msg = (
        "1 validation error detected: Value 'Server' at 'type' failed to satisfy constraint: "
        "Member must satisfy enum value set: [Client]"
    )
    assert msg == want_enum_msg, f"Type=Server refusal message: {msg!r} != {want_enum_msg!r}"
    control, control_msg, request_id = _error(
        lambda: ds.enable_ldaps(DirectoryId=missing, Type="Client")
    )
    assert control == "DirectoryDoesNotExistException", (
        f"control: Type=Client should pass the enum and be refused by the lookup, got {control!r}"
    )
    want_control_msg = f"Directory: '{missing}' does not exist. : RequestId: {request_id}"
    assert control_msg == want_control_msg, (
        f"control: Type=Client refusal message: {control_msg!r} != {want_control_msg!r}"
    )


def _error(fn) -> tuple[str, str, str]:
    """(code, message, request_id) fn() raises; RAISES when the call succeeds, never returns a sentinel."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        request_id = (exc.response.get("ResponseMetadata") or {}).get("RequestId")
        return err["Code"], err.get("Message", ""), request_id
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _unknown_directory_id() -> str:
    """A well-formed id (``^d-[0-9a-f]{10}$``) no directory carries: random, so never a real one."""
    import uuid

    return "d-" + uuid.uuid4().hex[:10]


def _listed_ids(ds) -> set[str]:
    """Every directory id DescribeDirectories serves, following NextToken."""
    ids: set[str] = set()
    kwargs: dict = {}
    while True:
        page = ds.describe_directories(**kwargs)
        ids.update(d["DirectoryId"] for d in page.get("DirectoryDescriptions", []))
        if not page.get("NextToken"):
            return ids
        kwargs["NextToken"] = page["NextToken"]


def _listed_names(ds) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {}
    while True:
        page = ds.describe_directories(**kwargs)
        names.update(d["Name"] for d in page.get("DirectoryDescriptions", []))
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
