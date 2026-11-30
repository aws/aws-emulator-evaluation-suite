"""describe-directories-id-outside-the-d-hex10-pattern-rejected-validation."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "describe-directories-id-outside-the-d-hex10-pattern-rejected-validation"
GROUP = "directory-lookup"
SERVICES = ["ds"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeDirectories with an id outside the ``d-`` + 10 hex pattern is refused ValidationException before any lookup, with the exact constraint message.

    Positive control: a well-formed but unknown id reaches the lookup and is refused EntityDoesNotExistException instead, with the exact lookup message.
    """
    ds = ctx.client("ds")
    bad_id = "dir-not-an-id"
    code, msg, _ = _error(lambda: ds.describe_directories(DirectoryIds=[bad_id]))
    assert code == "ValidationException", (
        f"a malformed directory id should be refused ValidationException, got {code!r}: {msg}"
    )
    expected_msg = (
        f"1 validation error detected: Value '[{bad_id}]' at 'directoryIds' failed to satisfy "
        f"constraint: Member must satisfy constraint: [Member must satisfy regular expression "
        f"pattern: ^d-[0-9a-f]{{10}}$]"
    )
    assert msg == expected_msg, f"unexpected ValidationException message: {msg!r}"

    unknown_id = _unknown_directory_id()
    control, cmsg, crequest_id = _error(lambda: ds.describe_directories(DirectoryIds=[unknown_id]))
    assert control == "EntityDoesNotExistException", (
        f"control: a WELL-FORMED unknown id should reach the lookup and be refused "
        f"EntityDoesNotExistException, got {control!r}"
    )
    expected_cmsg = f"Invalid directory ID(s): {unknown_id}. : RequestId: {crequest_id}"
    assert cmsg == expected_cmsg, f"unexpected EntityDoesNotExistException message: {cmsg!r}"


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
