"""filter-pattern-array-wildcard-regex-matches-any-element."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-pattern-array-wildcard-regex-matches-any-element"
GROUP = "filter-pattern"
SERVICES = ["logs"]

_DOCS = [
    {"ref": "first-hit", "arrayKey": ["value", "another value"]},
    {"ref": "later-hit", "arrayKey": ["zzz", "qq", "valid"]},
    {"ref": "short", "arrayKey": ["va", "vax"]},
    {"ref": "other-key", "otherKey": ["value"]},
    {"ref": "empty", "arrayKey": []},
]


def _teardown(undo, *not_found: str):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refs(logs, group: str, pattern: str, deadline: float) -> list[str]:
    """The `ref` of every event ``pattern`` returns, gathered across all pages."""
    refs: list[str] = []
    kwargs = {"logGroupName": group, "filterPattern": pattern}
    while True:
        page = logs.filter_log_events(**kwargs)
        refs.extend(json.loads(e["message"])["ref"] for e in page["events"])
        token = page.get("nextToken")
        if not token:
            return refs
        if time.monotonic() > deadline:
            raise AssertionError(f"pattern {pattern!r} still paging at the deadline")
        kwargs["nextToken"] = token


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`{ $.arrayKey[*] = %val.{2}% }` returns an event when any element of the array matches the
    regex, a later element included, while `$.arrayKey[0]` tests the first element only.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntax.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-arrwild-")
    stream = "docs"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    base = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": base + i, "message": json.dumps(d)} for i, d in enumerate(_DOCS)],
    )
    every_ref = {d["ref"] for d in _DOCS}

    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(20.0, min(120.0, left - 60.0))
    while True:
        seen = _refs(logs, group, "", deadline)
        if set(seen) == every_ref:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"only {sorted(set(seen))!r} of {sorted(every_ref)!r} searchable")
        time.sleep(2)

    wildcard = _refs(logs, group, "{ $.arrayKey[*] = %val.{2}% }", deadline)
    assert sorted(wildcard) == ["first-hit", "later-hit"], (
        f"$.arrayKey[*] = %val.{{2}}% matched {sorted(wildcard)!r}; expected the two events with an "
        "element holding 'val' and two more characters"
    )

    first = _refs(logs, group, "{ $.arrayKey[0] = %val.{2}% }", deadline)
    assert first == ["first-hit"], (
        f"$.arrayKey[0] = %val.{{2}}% matched {first!r}; only the first element may be tested"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
