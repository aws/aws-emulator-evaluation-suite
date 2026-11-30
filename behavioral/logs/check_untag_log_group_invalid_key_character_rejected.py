"""untag-log-group-invalid-key-character-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-log-group-invalid-key-character-rejected"
GROUP = "tagging"
SERVICES = ["logs"]


def _refused(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _tags_once_equal(logs, group: str, want: dict[str, str]) -> dict[str, str]:
    """The group's tags once they equal ``want``; a tag write is not read back at once everywhere."""
    deadline = time.monotonic() + 30
    while True:
        have = logs.list_tags_log_group(logGroupName=group)["tags"]
        if have == want:
            return have
        if time.monotonic() > deadline:
            raise AssertionError(f"the group's tags stayed {have!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagLogGroup refuses a request naming a tag key with '#' and removes none of the keys it
    names; the request without that key removes exactly the named tag.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-untag-")
    start = {"sim2real": CHECK, "keep-me": "one", "drop-me": "two"}
    logs.create_log_group(logGroupName=group, tags=start)
    ctx.on_cleanup(lambda: _drop_group(logs, group))

    _tags_once_equal(logs, group, start)

    code, message = _refused(
        lambda: logs.untag_log_group(logGroupName=group, tags=["drop-me", "bad#key"])
    )
    assert (code, message) == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'tags' failed to satisfy constraint: Member must "
        "satisfy constraint: [Member must have length less than or equal to 128, Member must "
        "have length greater than or equal to 1, Member must satisfy regular expression "
        "pattern: ^([\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]+)$]",
    ), f"an untag naming 'bad#key' was answered {code!r} {message!r}"
    have = logs.list_tags_log_group(logGroupName=group)["tags"]
    assert have == start, f"after the refused untag the group carries {have!r}, expected {start!r}"

    logs.untag_log_group(logGroupName=group, tags=["drop-me"])
    want = {"sim2real": CHECK, "keep-me": "one"}
    have = _tags_once_equal(logs, group, want)
    assert "drop-me" not in have, f"the legal untag left 'drop-me' on the group: {have!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
