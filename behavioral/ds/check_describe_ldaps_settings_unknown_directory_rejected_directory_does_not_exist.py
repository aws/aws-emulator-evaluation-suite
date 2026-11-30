"""describe-ldaps-settings-unknown-directory-rejected-directory-does-not-exist."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "describe-ldaps-settings-unknown-directory-rejected-directory-does-not-exist"
GROUP = "ldaps"
SERVICES = ["ds"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeLDAPSSettings on an unknown directory is refused DirectoryDoesNotExistException.

    The LDAPS family's not-found code differs from DescribeDirectories' (EntityDoesNotExistException),
    which is also the positive control here.
    """
    ds = ctx.client("ds")
    missing = _unknown_directory_id()
    code, msg, request_id = _error(lambda: ds.describe_ldaps_settings(DirectoryId=missing))
    assert code == "DirectoryDoesNotExistException", (
        f"LDAPS settings of an unknown directory should be refused DirectoryDoesNotExistException, "
        f"got {code!r}: {msg}"
    )
    expected_msg = f"Directory: '{missing}' does not exist. : RequestId: {request_id}"
    assert msg == expected_msg, (
        f"DescribeLDAPSSettings(DirectoryId={missing}) should refuse with {expected_msg!r}, "
        f"got {msg!r}"
    )
    control, control_msg, control_request_id = _error(
        lambda: ds.describe_directories(DirectoryIds=[missing])
    )
    assert control == "EntityDoesNotExistException", (
        f"control: DescribeDirectories on the same id should be refused EntityDoesNotExistException, "
        f"got {control!r}"
    )
    expected_control_msg = f"Invalid directory ID(s): {missing}. : RequestId: {control_request_id}"
    assert control_msg == expected_control_msg, (
        f"control: DescribeDirectories(DirectoryIds=[{missing}]) should refuse with "
        f"{expected_control_msg!r}, got {control_msg!r}"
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
