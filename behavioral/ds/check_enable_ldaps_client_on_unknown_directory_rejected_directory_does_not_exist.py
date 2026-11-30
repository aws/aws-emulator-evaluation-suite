"""enable-ldaps-client-on-unknown-directory-rejected-directory-does-not-exist."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "enable-ldaps-client-on-unknown-directory-rejected-directory-does-not-exist"
GROUP = "ldaps"
SERVICES = ["ds"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """EnableLDAPS(Type=Client) on an unknown directory is refused DirectoryDoesNotExistException.

    Positive control: DisableLDAPS on the same id is refused the same way, so the code belongs to
    the LDAPS family and is not an artefact of the enable path.
    """
    ds = ctx.client("ds")
    missing = _unknown_directory_id()
    code, msg, rid = _error(lambda: ds.enable_ldaps(DirectoryId=missing, Type="Client"))
    assert code == "DirectoryDoesNotExistException", (
        f"EnableLDAPS on an unknown directory should be refused DirectoryDoesNotExistException, "
        f"got {code!r}: {msg}"
    )
    want = _not_exist_message(missing, rid)
    assert msg == want, f"EnableLDAPS on an unknown directory message: {msg!r} != {want!r}"

    control, control_msg, control_rid = _error(
        lambda: ds.disable_ldaps(DirectoryId=missing, Type="Client")
    )
    assert control == "DirectoryDoesNotExistException", (
        f"control: DisableLDAPS on the same id should be refused DirectoryDoesNotExistException, "
        f"got {control!r}"
    )
    want = _not_exist_message(missing, control_rid)
    assert control_msg == want, (
        f"control: DisableLDAPS on the same id message: {control_msg!r} != {want!r}"
    )


def _error(fn) -> tuple[str, str, str]:
    """(code, message, request_id) fn() raises; RAISES when the call succeeds, never a sentinel."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        rid = exc.response.get("ResponseMetadata", {}).get("RequestId", "")
        return err["Code"], err.get("Message", ""), rid
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _not_exist_message(directory_id: str, request_id: str) -> str:
    """The exact DirectoryDoesNotExistException message DS returns for an absent directory id."""
    return f"Directory: '{directory_id}' does not exist. : RequestId: {request_id}"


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
