"""field-dropped-from-index-policy-reported-inactive."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "field-dropped-from-index-policy-reported-inactive"
GROUP = "field-indexes"
SERVICES = ["logs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _categories(logs, group: str, categories=None) -> dict:
    """Field name to indexCategory, over every page DescribeFieldIndexes returns for ``group``."""
    kw = {"logGroupIdentifiers": [group]}
    if categories is not None:
        kw["indexCategories"] = categories
    found, token = {}, None
    while True:
        page = logs.describe_field_indexes(**kw, **({"nextToken": token} if token else {}))
        found.update({i["fieldIndexName"]: i.get("indexCategory") for i in page["fieldIndexes"]})
        token = page.get("nextToken")
        if not token:
            return found


def _ingest(logs, group: str, stream: str, body: dict) -> None:
    now = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[
        {"timestamp": now + i, "message": json.dumps({**body, "seq": i})} for i in range(4)])


def _await(ctx, logs, group: str, want: dict, share: float) -> dict:
    """Poll the default listing until every field in ``want`` shows its category, or raise;
    the wait takes ``share`` of the time left after a margin for teardown."""
    left = ctx.time_left()
    left = 1200.0 if left is None else left
    deadline = time.monotonic() + max(30.0, (left - 60.0) * share)
    pause = 2.0
    while True:
        seen = _categories(logs, group)
        if all(seen.get(f) == c for f, c in want.items()):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"wanted {want!r}; DescribeFieldIndexes reported {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A field removed from a log group's index policy turns from CUSTOM to INACTIVE in
    DescribeFieldIndexes, is listed under INACTIVE and no longer under CUSTOM, and the
    replacement policy reads back as written.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeFieldIndexes.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-fdrop-")
    stream, first, second = "events", "tenantKey", "regionKey"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.put_index_policy(logGroupIdentifier=group, policyDocument=json.dumps({"Fields": [first]}))
    ctx.on_cleanup(_teardown(lambda: logs.delete_index_policy(logGroupIdentifier=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    _ingest(logs, group, stream, {first: "t-1", second: "r-1"})
    _await(ctx, logs, group, {first: "CUSTOM"}, share=0.5)

    replaced = json.dumps({"Fields": [second]})
    logs.put_index_policy(logGroupIdentifier=group, policyDocument=replaced)
    stored = []
    for n in range(10):  # the replacement may take a moment to read back
        stored = logs.describe_index_policies(logGroupIdentifiers=[group])["indexPolicies"]
        if [p["policyDocument"] for p in stored] == [replaced]:
            break
        time.sleep(min(2 ** n, 8) / 2)
    assert [p["policyDocument"] for p in stored] == [replaced], (
        f"the replaced policy reads back as {[p['policyDocument'] for p in stored]!r}")
    _ingest(logs, group, stream, {first: "t-2", second: "r-2"})

    _await(ctx, logs, group, {first: "INACTIVE"}, share=1.0)

    custom = _categories(logs, group, ["CUSTOM"])
    assert first not in custom and set(custom.values()) <= {"CUSTOM"}, (
        f"indexCategories CUSTOM returned {custom!r}")
    inactive = _categories(logs, group, ["INACTIVE"])
    assert inactive.get(first) == "INACTIVE" and set(inactive.values()) == {"INACTIVE"}, (
        f"indexCategories INACTIVE returned {inactive!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
