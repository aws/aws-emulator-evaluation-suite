"""describe-directories-empty-id-list-rejected-invalid-parameter."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "describe-directories-empty-id-list-rejected-invalid-parameter"
GROUP = "directory-lookup"
SERVICES = ["ds"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeDirectories with an explicit empty DirectoryIds list is refused InvalidParameterException,
    distinct from omitting the filter, which succeeds. An emulator that treats "no ids given" as one
    case (always the full inventory, or always this error) gets one of the two wrong.
    """
    ds = ctx.client("ds")
    inventory = ds.describe_directories()
    assert isinstance(inventory.get("DirectoryDescriptions"), list), (
        f"omitting DirectoryIds should succeed with a DirectoryDescriptions list: {inventory}"
    )
    code, msg, request_id = _error(lambda: ds.describe_directories(DirectoryIds=[]))
    assert code == "InvalidParameterException", (
        f"an explicit empty DirectoryIds list should be refused InvalidParameterException, got {code!r}: {msg}"
    )
    expected_msg = f"If specified, DirectoryIds must have at least one DirectoryId. : RequestId: {request_id}"
    assert msg == expected_msg, f"expected message {expected_msg!r}, got {msg!r}"


def _error(fn) -> tuple[str, str, str]:
    """(code, message, request_id) fn() raises; RAISES when the call succeeds, never returns a sentinel."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        request_id = exc.response.get("ResponseMetadata", {}).get("RequestId")
        return err["Code"], err.get("Message", ""), request_id
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
