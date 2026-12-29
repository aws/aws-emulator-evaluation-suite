"""field-indexes-without-categories-list-default-custom-inactive-union."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "field-indexes-without-categories-list-default-custom-inactive-union"
GROUP = "field-indexes"
SERVICES = ["logs"]

_FIELD = "tenantKey"
_DROPPED = "retiredKey"
_IMPLIED = ("DEFAULT", "CUSTOM", "INACTIVE")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _indexes(logs, group: str, categories=None) -> set:
    """(fieldIndexName, indexCategory) pairs DescribeFieldIndexes reports for ``group``."""
    kwargs = {"logGroupIdentifiers": [group]}
    if categories is not None:
        kwargs["indexCategories"] = categories
    found, token = set(), None
    while True:
        if token:
            kwargs["nextToken"] = token
        page = logs.describe_field_indexes(**kwargs)
        found |= {(i["fieldIndexName"], i.get("indexCategory")) for i in page["fieldIndexes"]}
        token = page.get("nextToken")
        if not token:
            return found


def _wait_for(ctx, logs, group: str, category: str, field: str) -> None:
    """Poll the ``category``-only listing until it reports ``field``; discovery is asynchronous."""
    left = ctx.time_left()
    budget = 300.0 if left is None else max(30.0, min(300.0, (left - 60.0) / 2))
    deadline, pause = time.monotonic() + budget, 2.0
    while True:
        found = _indexes(logs, group, [category])
        if (field, category) in found:
            return
        assert time.monotonic() < deadline, (
            f"{field!r} never listed as {category}: "
            f"the {category} filter returned {sorted(found)!r}"
        )
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """DescribeFieldIndexes with indexCategories omitted lists exactly the union of the DEFAULT,
    CUSTOM and INACTIVE category reads: a field in the index policy as CUSTOM and a field removed
    from the policy as INACTIVE.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeFieldIndexes.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-fidx-omit-")
    stream = "tenants"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_index_policy(logGroupIdentifier=group),
                  "ResourceNotFoundException")
    )
    logs.put_index_policy(
        logGroupIdentifier=group, policyDocument=json.dumps({"Fields": [_FIELD, _DROPPED]})
    )
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    base_ms = int(time.time() * 1000)
    resp = logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[
            {
                "timestamp": base_ms + n,
                "message": json.dumps({_FIELD: f"t-{n}", _DROPPED: f"r-{n}", "units": n}),
            }
            for n in range(4)
        ],
    )
    assert "rejectedLogEventsInfo" not in resp, f"PutLogEvents rejected events: {resp!r}"
    _wait_for(ctx, logs, group, "CUSTOM", _DROPPED)

    logs.put_index_policy(logGroupIdentifier=group, policyDocument=json.dumps({"Fields": [_FIELD]}))
    _wait_for(ctx, logs, group, "INACTIVE", _DROPPED)

    # Each round re-reads every view so the comparison is between reads of one settled state.
    deadline, pause = time.monotonic() + 120.0, 2.0
    while True:
        omitted = _indexes(logs, group)
        union = set()
        for category in _IMPLIED:
            union |= _indexes(logs, group, [category])
        if omitted == union:
            break
        assert time.monotonic() < deadline, (
            f"the default listing {sorted(omitted)!r} differs from the explicit union "
            f"{sorted(union)!r}"
        )
        time.sleep(pause)
        pause = min(pause * 2, 20.0)

    assert (_FIELD, "CUSTOM") in omitted, (
        f"the default listing omits the policy field: {sorted(omitted)!r}"
    )
    assert (_DROPPED, "INACTIVE") in omitted, (
        f"the default listing omits the field removed from the policy: {sorted(omitted)!r}"
    )
    assert any(c == "DEFAULT" for _, c in omitted), (
        f"the default listing holds no DEFAULT field: {sorted(omitted)!r}"
    )
    categories = {c for _, c in omitted}
    assert categories <= set(_IMPLIED), (
        f"the default listing held categories {sorted(categories)!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
