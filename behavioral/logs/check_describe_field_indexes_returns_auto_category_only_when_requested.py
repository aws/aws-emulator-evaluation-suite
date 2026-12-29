"""describe-field-indexes-returns-auto-category-only-when-requested."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-field-indexes-returns-auto-category-only-when-requested"
GROUP = "field-indexes"
SERVICES = ["logs"]

_DEFAULT_EXAMPLES = {"@logStream", "@data_format"}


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


def _listing(logs, group: str, categories=None) -> dict:
    """Every field index DescribeFieldIndexes reports for ``group``, by name to category."""
    kw = {"logGroupIdentifiers": [group]}
    if categories is not None:
        kw["indexCategories"] = categories
    found, token = {}, None
    while True:
        page = logs.describe_field_indexes(**kw, **({"nextToken": token} if token else {}))
        for idx in page["fieldIndexes"]:
            found[idx["fieldIndexName"]] = idx
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """DescribeFieldIndexes filters by indexCategories: with none it reports DEFAULT and CUSTOM
    fields but never AUTO, AUTO alone never returns a DEFAULT or CUSTOM field, CUSTOM plus AUTO
    drops DEFAULT, and DEFAULT alone returns only DEFAULT fields.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatchLogs-Field-Indexing-Automatic.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeFieldIndexes.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-fidx-")
    stream, field = "orders", "orderRef"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.put_index_policy(logGroupIdentifier=group,
                          policyDocument=json.dumps({"Fields": [field]}))
    ctx.on_cleanup(_teardown(lambda: logs.delete_index_policy(logGroupIdentifier=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    now = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[
        {"timestamp": now + i, "message": json.dumps({field: f"ord-{i}", "status": "PAID"})}
        for i in range(5)])
    group_arn = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"][0]["logGroupArn"]
    assert re.fullmatch(rf"arn:[^:]+:logs:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"log-group:{re.escape(group)}(:\*)?", group_arn), (
        f"log group ARN has an unexpected form: {group_arn.replace(ctx.account, '<a>')!r}")

    # The policy's field is reported once CloudWatch Logs has scanned the ingested events.
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(30.0, left - 90.0)
    pause = 2.0
    while True:
        plain = _listing(logs, group)
        if field in plain:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{field!r} never appeared; reported fields: {sorted(plain)!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)

    plain_cats = {n: i.get("indexCategory") for n, i in plain.items()}
    assert plain_cats[field] == "CUSTOM", f"the policy field's category: {plain_cats[field]!r}"
    assert plain[field].get("logGroupIdentifier") == group_arn, (
        "the policy field names log group "
        f"{plain[field].get('logGroupIdentifier', '').replace(ctx.account, '<a>')!r}")
    assert _DEFAULT_EXAMPLES <= {n for n, c in plain_cats.items() if c == "DEFAULT"}, (
        f"without indexCategories the DEFAULT fields were {plain_cats!r}")
    assert set(plain_cats.values()) <= {"DEFAULT", "CUSTOM", "INACTIVE"}, (
        f"without indexCategories the categories were {sorted(set(plain_cats.values()))!r}")

    auto_only = {n: i.get("indexCategory") for n, i in _listing(logs, group, ["AUTO"]).items()}
    assert field not in auto_only and not (_DEFAULT_EXAMPLES & set(auto_only)), (
        f"indexCategories AUTO returned non-automatic fields: {auto_only!r}")
    assert set(auto_only.values()) <= {"AUTO"}, f"indexCategories AUTO returned {auto_only!r}"

    mixed = {n: i.get("indexCategory") for n, i in
             _listing(logs, group, ["CUSTOM", "AUTO"]).items()}
    assert mixed.get(field) == "CUSTOM", f"indexCategories CUSTOM+AUTO returned {mixed!r}"
    assert set(mixed.values()) <= {"CUSTOM", "AUTO"}, (
        f"indexCategories CUSTOM+AUTO returned other categories: {mixed!r}")

    defaults = {n: i.get("indexCategory") for n, i in _listing(logs, group, ["DEFAULT"]).items()}
    assert _DEFAULT_EXAMPLES <= set(defaults) and field not in defaults, (
        f"indexCategories DEFAULT returned {defaults!r}")
    assert set(defaults.values()) == {"DEFAULT"}, f"indexCategories DEFAULT returned {defaults!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
