"""describe-field-indexes-five-index-categories-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-field-indexes-five-index-categories-rejected"
GROUP = "field-indexes"
SERVICES = ["logs"]

_RAW = Config(parameter_validation=False)
_ALL_FOUR = ["DEFAULT", "CUSTOM", "AUTO", "INACTIVE"]
_FIELD = "orderRef"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _gone_ok(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _index_names(logs, group: str, categories: list) -> dict:
    """fieldIndexName -> indexCategory for ``group`` under the given category filter."""
    kwargs = {"logGroupIdentifiers": [group], "indexCategories": categories}
    out, token = {}, None
    while True:
        if token:
            kwargs["nextToken"] = token
        page = logs.describe_field_indexes(**kwargs)
        for idx in page["fieldIndexes"]:
            out[idx["fieldIndexName"]] = idx.get("indexCategory")
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeFieldIndexes takes at most four index categories: with all four it reports a
    policy-indexed field as CUSTOM, a DEFAULT-only filter omits it, and a fifth entry is refused.
    """
    logs = ctx.client("logs", config=_RAW)
    group = ctx.unique_name("sim2real-fidx-cats-")
    stream = "orders"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _gone_ok(lambda: logs.delete_log_group(logGroupName=group)))
    logs.put_index_policy(
        logGroupIdentifier=group, policyDocument=json.dumps({"Fields": [_FIELD]})
    )
    ctx.on_cleanup(lambda: _gone_ok(lambda: logs.delete_index_policy(logGroupIdentifier=group)))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    base = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[
            {"timestamp": base + n, "message": json.dumps({_FIELD: f"o-{n}", "qty": n})}
            for n in range(3)
        ],
    )

    # The index scan that reports a policy field runs in the background after ingestion.
    deadline, pause = time.monotonic() + 240, 2.0
    while True:
        four = _index_names(logs, group, _ALL_FOUR)
        if _FIELD in four:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{_FIELD!r} never reported under all four categories: {four!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    assert four[_FIELD] == "CUSTOM", f"{_FIELD!r} was reported as {four[_FIELD]!r}, not CUSTOM"

    default_only = _index_names(logs, group, ["DEFAULT"])
    assert _FIELD not in default_only, (
        f"a DEFAULT-only filter still listed the CUSTOM field: {default_only!r}"
    )
    assert set(default_only.values()) <= {"DEFAULT"}, (
        f"a DEFAULT-only filter returned other categories: {default_only!r}"
    )

    five = _ALL_FOUR + ["CUSTOM"]
    got = _refusal(
        lambda: logs.describe_field_indexes(logGroupIdentifiers=[group], indexCategories=five)
    )
    assert got == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'indexCategories' failed to satisfy constraint: "
        "Member must have length less than or equal to 4",
    ), f"five categories gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
