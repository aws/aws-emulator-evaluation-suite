"""filter-log-events-second-wildcard-selector-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-second-wildcard-selector-rejected"
GROUP = "filter-pattern"
SERVICES = ["logs"]

_ONE_WILDCARD = '{ $.items[*].color = "red" }'
_TWO_WILDCARDS = '{ $.items[*].tags[*] = "red" }'


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _matches(logs, group: str, pattern: str) -> set[str]:
    """The order id of every event ``pattern`` selects, across all pages."""
    found: set[str] = set()
    kwargs = {"logGroupName": group, "filterPattern": pattern}
    while True:
        page = logs.filter_log_events(**kwargs)
        found.update(json.loads(e["message"])["order"] for e in page["events"])
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A JSON filter pattern may hold one wildcard selector: FilterLogEvents matches events
    through `[*]` once and refuses a property selector with a second `[*]`.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntax.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-wildcards-")
    stream = "orders"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    docs = [
        {"order": "o1", "items": [{"color": "blue", "tags": ["x"]}, {"color": "red", "tags": ["red"]}]},
        {"order": "o2", "items": [{"color": "green", "tags": ["red"]}]},
        {"order": "o3", "items": [{"color": "blue", "tags": ["y"]}]},
    ]
    now = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": now + i, "message": json.dumps(d)} for i, d in enumerate(docs)],
    )

    deadline = time.monotonic() + 90.0
    stored: set[str] = set()
    while len(stored) < len(docs):
        stored = _matches(logs, group, '{ $.order = "o*" }')
        if len(stored) >= len(docs):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"only {sorted(stored)!r} of the written events became readable")
        time.sleep(2.0)

    one = _matches(logs, group, _ONE_WILDCARD)
    assert one == {"o1"}, f"{_ONE_WILDCARD!r} should select only o1, got {sorted(one)!r}"

    code, message = _refusal(
        lambda: logs.filter_log_events(logGroupName=group, filterPattern=_TWO_WILDCARDS)
    )
    expected = (
        "Your filter pattern has a JSON path selector that exceeds the maximum of 1 wildcard "
        "allowed per json selector."
    )
    assert (code, message) == ("InvalidParameterException", expected), (
        f"{_TWO_WILDCARDS!r} should be refused with InvalidParameterException {expected!r}; "
        f"got {code!r} {message!r}"
    )

    again = _matches(logs, group, _ONE_WILDCARD)
    assert again == {"o1"}, f"after the refusal {_ONE_WILDCARD!r} selected {sorted(again)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
