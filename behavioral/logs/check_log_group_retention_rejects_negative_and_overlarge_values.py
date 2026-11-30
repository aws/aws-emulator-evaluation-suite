"""log-group-retention-rejects-negative-and-overlarge-values."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "log-group-retention-rejects-negative-and-overlarge-values"
GROUP = "log-group-validation"
SERVICES = ["logs"]

_INVALID_RETENTION_MESSAGE = (
    "Invalid retention value. Valid values are: [1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, "
    "400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653]"
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutRetentionPolicy's enumeration check rejects a negative value and a value far past the
    maximum entry with the identical InvalidParameterException and message an in-range non-member
    gets, never a sign or magnitude check in front of it, and leaves the prior retention in place.
    """
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-behav-lg-retention700-")
    logs.create_log_group(logGroupName=name, tags={"sim2real-check": CHECK})
    ctx.on_cleanup(lambda: logs.delete_log_group(logGroupName=name))

    logs.put_retention_policy(logGroupName=name, retentionInDays=731)
    assert _retention(logs, name) == 731, "positive control: retentionInDays=731 did not read back"

    for bad in (-1, 10_000_000):
        code, message = _error(
            lambda bad=bad: logs.put_retention_policy(logGroupName=name, retentionInDays=bad)
        )
        assert code == "InvalidParameterException", (
            f"retentionInDays={bad} was refused {code!r}, not InvalidParameterException"
        )
        assert message == _INVALID_RETENTION_MESSAGE, (
            f"retentionInDays={bad} refusal message was {message!r}"
        )
        assert _retention(logs, name) == 731, (
            f"a refused retentionInDays={bad} changed the group's retention"
        )


# ===== helpers =====


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn()'s ClientError carries; RAISES when the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call succeeded; real AWS rejects it: {result!r}")


def _retention(logs, name: str) -> int | None:
    """The retentionInDays DescribeLogGroups reports for `name`, or None if absent."""
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
        for g in page.get("logGroups") or []:
            if g["logGroupName"] == name:
                return g.get("retentionInDays")
    raise AssertionError(f"log group {name!r} is missing from DescribeLogGroups")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
