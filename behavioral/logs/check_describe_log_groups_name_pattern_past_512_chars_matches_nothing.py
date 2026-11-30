"""describe-log-groups-name-pattern-past-512-chars-matches-nothing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-log-groups-name-pattern-past-512-chars-matches-nothing"
GROUP = "input-bounds"
SERVICES = ["logs"]

_NAME_MAX = 512


def _gone_ok(undo, *missing: str):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _run


def _matching_names(logs, pattern: str) -> list[str]:
    pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePattern=pattern)
    return [g["logGroupName"] for page in pages for g in page["logGroups"]]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeLogGroups matches a 512-character logGroupNamePattern equal to a group's full name,
    and answers a 513-character pattern, one longer than any group name, with an empty list.
    """
    logs = ctx.client("logs")
    stem = ctx.unique_name("sim2real-dlgp-") + "-"
    group = stem + "q" * (_NAME_MAX - len(stem))
    assert len(group) == _NAME_MAX, f"group name is {len(group)} characters, wanted 512"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=group),
                            "ResourceNotFoundException"))

    # The whole 512-character name is a pattern that matches the group as a substring.
    deadline = time.monotonic() + 60
    found = _matching_names(logs, group)
    while group not in found and time.monotonic() < deadline:
        time.sleep(2)
        found = _matching_names(logs, group)
    assert found == [group], (
        f"a 512-character pattern equal to the group's name matched {len(found)} group(s), "
        "expected exactly the one created"
    )

    # One character more is still a valid request; no group name can contain it.
    longer = _matching_names(logs, group + "q")
    assert longer == [], (
        f"a 513-character pattern extending the group's name matched {len(longer)} group(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
