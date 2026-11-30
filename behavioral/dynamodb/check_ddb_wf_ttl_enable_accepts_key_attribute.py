"""ddb-wf-ttl-enable-accepts-key-attribute."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddb-wf-ttl-enable-accepts-key-attribute"
GROUP = "representation"
SERVICES = ["dynamodb"]


def _poll_until(probe, predicate, *, timeout_s=120, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A fresh table reports TTL DISABLED with no AttributeName at all, then UpdateTimeToLive
    accepts naming the table's own range key as the TTL attribute and converges to ENABLED on
    it, though that key is a String, not a Number.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-ttl-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    before = ddb.describe_time_to_live(TableName=name)["TimeToLiveDescription"]
    assert before.get("TimeToLiveStatus") == "DISABLED", (
        f"TimeToLiveStatus is {before.get('TimeToLiveStatus')!r} on a table that never enabled "
        f"TTL, expected 'DISABLED'; the whole description was {before!r}"
    )
    assert "AttributeName" not in before, (
        f"DescribeTimeToLive named AttributeName {before.get('AttributeName')!r} on a table with "
        f"TTL disabled; with no TTL there is no attribute and the key must be absent"
    )

    enabled = ddb.update_time_to_live(
        TableName=name, TimeToLiveSpecification={"Enabled": True, "AttributeName": "timestamp"},
    )["TimeToLiveSpecification"]
    assert enabled == {"Enabled": True, "AttributeName": "timestamp"}, (
        f"UpdateTimeToLive must accept the range key 'timestamp' as the TTL attribute and echo "
        f"it back even though it is a String key attribute, not a Number; got {enabled!r}"
    )

    live = _poll_until(
        lambda: ddb.describe_time_to_live(TableName=name)["TimeToLiveDescription"],
        lambda ttl: ttl.get("TimeToLiveStatus") == "ENABLED",
        description=f"TTL on {name} reaching ENABLED on the range key",
    )
    assert (live.get("TimeToLiveStatus"), live.get("AttributeName")) == ("ENABLED", "timestamp"), (
        f"TTL must converge to ENABLED naming the range key 'timestamp'; got {live!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
