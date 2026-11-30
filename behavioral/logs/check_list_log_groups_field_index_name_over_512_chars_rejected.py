"""list-log-groups-field-index-name-over-512-chars-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-log-groups-field-index-name-over-512-chars-rejected"
GROUP = "input-bounds"
SERVICES = ["logs"]

_FIELD_NAME_MAX = 512


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _gone_ok(undo, *missing: str):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _run


def _listed(logs, pattern: str, fields: list[str] | None = None) -> list[str]:
    """Every log group name ListLogGroups returns for ``pattern``, filtered by ``fields``."""
    names: list[str] = []
    kwargs: dict = {"logGroupNamePattern": pattern}
    if fields is not None:
        kwargs["fieldIndexNames"] = fields
    while True:
        page = logs.list_log_groups(**kwargs)
        names.extend(g["logGroupName"] for g in page.get("logGroups", []))
        token = page.get("nextToken")
        if not token:
            return names
        kwargs["nextToken"] = token


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListLogGroups takes a 512-character field index name, which filters out a group that
    indexes no such field, and refuses a 513-character one with InvalidParameterException.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-llgfi-")
    pattern = group.rsplit("-", 1)[-1]

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=group),
                            "ResourceNotFoundException"))

    # Control: the name pattern alone lists the group.
    deadline = time.monotonic() + 60
    found = _listed(logs, pattern)
    while group not in found and time.monotonic() < deadline:
        time.sleep(2)
        found = _listed(logs, pattern)
    assert found == [group], (
        f"the name pattern listed {len(found)} group(s), expected exactly the one created"
    )

    # At the bound: the same listing with a 512-character field name is accepted and excludes it.
    at_limit = "f" * _FIELD_NAME_MAX
    narrowed = _listed(logs, pattern, [at_limit])
    assert narrowed == [], (
        f"a 512-character field name the group never indexed listed {len(narrowed)} group(s)"
    )

    got = _refusal(lambda: logs.list_log_groups(
        logGroupNamePattern=pattern, fieldIndexNames=[at_limit + "f"]
    ))
    want = (
        "InvalidParameterException",
        "1 validation error detected: Value at 'fieldIndexNames' failed to satisfy constraint: "
        "Member must satisfy constraint: [Member must have length less than or equal to 512, "
        "Member must have length greater than or equal to 1, Member must satisfy regular "
        "expression pattern: [\\p{L}\\p{M}\\p{N}\\p{P}\\p{S}\\p{Zs}]+]",
    )
    assert got == want, f"a 513-character field index name answered {got!r}, expected {want!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
