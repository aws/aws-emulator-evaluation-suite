"""cmk-encrypted-lookup-table-enriches-insights-query."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cmk-encrypted-lookup-table-enriches-insights-query"
GROUP = "lookup-table-encryption"
SERVICES = ["kms", "logs"]

_CSV = "sku,colour,warehouse\nP100,teal,north\nP200,amber,south\n"


def _gone(fn, code: str) -> None:
    """Run a delete, treating ``code`` as already deleted; any other failure raises."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _drop_table(logs, arn: str) -> None:
    """Delete the table and wait until a read reports it missing, so its key can go after."""
    _gone(lambda: logs.delete_lookup_table(lookupTableArn=arn), "ResourceNotFoundException")
    deadline = time.monotonic() + 60
    while True:
        try:
            logs.get_lookup_table(lookupTableArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("lookup table still readable 60 s after DeleteLookupTable")
        time.sleep(2)


def _key_policy(account: str, region: str, partition: str, table_arn: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Owner", "Effect": "Allow",
             "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "LogsLookupTable", "Effect": "Allow",
             "Principal": {"Service": f"logs.{region}.amazonaws.com"},
             "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*",
             "Condition": {"StringEquals": {"kms:EncryptionContext:aws:logs:arn": table_arn}}},
        ],
    })


def _query_rows(logs, group: str, query: str, start_s: int, end_s: int) -> list[dict]:
    """Run one Insights query to its terminal status and return its rows as dicts."""
    qid = logs.start_query(logGroupName=group, startTime=start_s, endTime=end_s,
                           queryString=query)["queryId"]
    deadline = time.monotonic() + 90
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in ("Complete", "Failed", "Cancelled", "Timeout"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"query {query!r} still {res['status']!r} after 90 s")
        time.sleep(1)
    assert res["status"] == "Complete", f"query ended {res['status']!r}, expected 'Complete'"
    return [{f["field"]: f["value"] for f in row} for row in res["results"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A lookup table created with a customer KMS key reports that key and its rows, and Logs
    Insights joins those rows into query results through the `lookup` command.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-lookup-tables-kms.html
    """
    logs = ctx.client("logs")
    kms = ctx.client("kms")

    table = ctx.unique_name("sim2real_xsvc_ltcmk_").replace("-", "_")
    placeholder = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-ltcmk-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = placeholder["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _gone(
        lambda: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7), "NotFoundException"))
    partition = key_arn.split(":")[1]
    table_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:lookup-table:{table}"
    kms.put_key_policy(KeyId=key_arn, PolicyName="default",
                       Policy=_key_policy(ctx.account, ctx.region, partition, table_arn))

    created = logs.create_lookup_table(lookupTableName=table, tableBody=_CSV, kmsKeyId=key_arn,
                                       tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda a=created["lookupTableArn"]: _drop_table(logs, a))
    assert created["lookupTableArn"] == table_arn, (
        f"CreateLookupTable returned ARN of shape {created['lookupTableArn'].split(':')[:6]!r}, "
        f"expected the lookup-table ARN for the requested name"
    )

    got = logs.get_lookup_table(lookupTableArn=table_arn)
    assert got.get("kmsKeyId") == key_arn, (
        f"GetLookupTable kmsKeyId was {got.get('kmsKeyId')!r}, expected the key the table was "
        "created with"
    )
    assert got["tableBody"] == _CSV, f"GetLookupTable tableBody was {got['tableBody']!r}"

    group = ctx.unique_name("sim2real-xsvc-ltcmk-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _gone(lambda: logs.delete_log_group(logGroupName=g),
                                         "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="orders")
    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="orders", logEvents=[
        {"timestamp": now_ms, "message": json.dumps({"order": "o1", "sku": "P100"})},
        {"timestamp": now_ms + 1, "message": json.dumps({"order": "o2", "sku": "P200"})},
        {"timestamp": now_ms + 2, "message": json.dumps({"order": "o3", "sku": "P999"})},
    ])

    query = (
        "fields order, sku, colour, warehouse "
        f"| lookup {table} sku OUTPUT colour, warehouse | sort order asc"
    )
    start_s, end_s = now_ms // 1000 - 300, now_ms // 1000 + 300
    # Insights indexes new events asynchronously; rerun the query until all three are visible.
    deadline = time.monotonic() + 150
    while True:
        rows = _query_rows(logs, group, query, start_s, end_s)
        if len(rows) >= 3 or time.monotonic() > deadline:
            break
        time.sleep(2)
    by_order = {r.get("order"): r for r in rows}
    assert sorted(by_order) == ["o1", "o2", "o3"], f"query returned orders {sorted(by_order)!r}"
    assert (by_order["o1"].get("colour"), by_order["o1"].get("warehouse")) == ("teal", "north"), (
        f"o1 enriched as {by_order['o1']!r}, expected colour teal, warehouse north"
    )
    assert (by_order["o2"].get("colour"), by_order["o2"].get("warehouse")) == ("amber", "south"), (
        f"o2 enriched as {by_order['o2']!r}, expected colour amber, warehouse south"
    )
    assert sorted(by_order["o3"]) == ["@ptr", "order", "sku"], (
        f"o3 has a sku absent from the table but was enriched as {by_order['o3']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
