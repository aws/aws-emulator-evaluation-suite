"""filter-log-events-filter-pattern-over-1024-characters-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-filter-pattern-over-1024-characters-rejected"
GROUP = "filter-patterns"
SERVICES = ["logs"]

_RAW = Config(parameter_validation=False)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _matches(logs, group: str, pattern: str) -> list:
    """Every message FilterLogEvents returns for ``pattern``, across pages."""
    kwargs = {"logGroupName": group, "filterPattern": pattern}
    out, token = [], None
    while True:
        if token:
            kwargs["nextToken"] = token
        page = logs.filter_log_events(**kwargs)
        out.extend(e["message"] for e in page["events"])
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FilterLogEvents pattern of exactly 1024 characters is applied and returns only the event
    holding that term, while a 1025-character pattern is refused.
    """
    logs = ctx.client("logs", config=_RAW)
    group = ctx.unique_name("sim2real-fpat-len-")
    stream = "app"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    term = ("k7" * 512)[:1024]
    hit = f"order accepted {term} total 12"
    miss = "order accepted short total 13"
    base = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": base, "message": hit}, {"timestamp": base + 1, "message": miss}],
    )

    # Ingested events become searchable shortly after PutLogEvents returns.
    deadline = time.monotonic() + 120
    while True:
        everything = _matches(logs, group, "")
        if len(everything) == 2:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"an empty pattern returned {len(everything)} of 2 events")
        time.sleep(3)
    assert sorted(everything) == sorted([hit, miss]), "an empty pattern did not return both events"

    assert len(term) == 1024, f"term is {len(term)} characters"
    found = _matches(logs, group, term)
    assert found == [hit], f"the 1024-character pattern returned {[m[:40] for m in found]!r}"

    got = _refusal(lambda: logs.filter_log_events(logGroupName=group, filterPattern=term + "x"))
    assert got == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'filterPattern' failed to satisfy constraint: "
        "Member must have length less than or equal to 1024",
    ), f"a 1025-character pattern gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
