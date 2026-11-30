"""describe-log-groups-name-prefix-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-log-groups-name-prefix-length-bounds-rejected"
GROUP = "validation"
SERVICES = ["logs"]

_MAX_NAME = 512


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raises when the call is accepted."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _names_with_prefix(logs, prefix: str) -> list[str]:
    pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix)
    return [g["logGroupName"] for page in pages for g in page["logGroups"]]


def _names_with(logs, prefix: str, name: str) -> list[str]:
    """Poll DescribeLogGroups for ``prefix`` until ``name`` is listed or 60 s pass."""
    deadline = time.monotonic() + 60
    while True:
        names = _names_with_prefix(logs, prefix)
        if name in names or time.monotonic() > deadline:
            return names
        time.sleep(3)


def _clauses(message: str) -> tuple[str, list[str]]:
    """A multi-error validation message as its header and its clauses, which AWS lists unordered."""
    header, _, body = message.partition(": ")
    return header, sorted(body.split("; "))


def _drop_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A logGroupNamePrefix of 1 and of 512 characters is served and finds the caller's own group,
    while an empty prefix and a 513-character one are refused before any lookup happens.
    """
    logs = ctx.client("logs")
    raw = ctx.client("logs", config=Config(parameter_validation=False, retries={"max_attempts": 1}))

    stem = ctx.unique_name("sim2real-dlgp-")
    group = (stem + "-" + "p" * _MAX_NAME)[:_MAX_NAME]
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda name=group: _drop_group(logs, name))

    full = _names_with(logs, group, group)
    assert full == [group], (
        f"a {len(group)}-character prefix equal to the group's whole name returned "
        f"{len(full)} group(s), expected only the group itself"
    )

    one = _names_with(logs, group[0], group)
    assert group in one, (
        f"a 1-character prefix {group[0]!r} returned {len(one)} group(s) without the created one"
    )

    over = group + "p"
    got = _refusal(lambda: raw.describe_log_groups(logGroupNamePrefix=over))
    want = (
        "InvalidParameterException",
        "1 validation error detected: Value at 'logGroupNamePrefix' failed to satisfy "
        "constraint: Member must have length less than or equal to 512",
    )
    assert got == want, f"a 513-character prefix gave {got!r}, expected {want!r}"

    code, message = _refusal(lambda: raw.describe_log_groups(logGroupNamePrefix=""))
    want = (
        "InvalidParameterException",
        "2 validation errors detected: Value at 'logGroupNamePrefix' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [\\.\\-_/#A-Za-z0-9]+; "
        "Value at 'logGroupNamePrefix' failed to satisfy constraint: Member must have length "
        "greater than or equal to 1",
    )
    assert (code, _clauses(message)) == (want[0], _clauses(want[1])), (
        f"an empty prefix gave {(code, message)!r}, expected {want!r} in any clause order"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
