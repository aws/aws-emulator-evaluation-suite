"""discovered-endpoint-rejects-conditional-put-like-the-regional-endpoint."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "discovered-endpoint-rejects-conditional-put-like-the-regional-endpoint"
GROUP = "endpoint-discovery"
SERVICES = ["dynamodb"]

_REFUSAL = ("ConditionalCheckFailedException", "The conditional request failed")


def _refusal(fn):
    """``(code, message, old item)`` of a refused write; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response.get("Item")
    raise AssertionError(f"expected the conditional put to be refused, but it succeeded: {result!r}")


def _until_active(ddb, name):
    deadline = time.monotonic() + 240
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table never reached ACTIVE; last status {status!r}")
        time.sleep(2)


def _remove_table(ddb, name):
    """Delete the table and poll until it is gone; any code but not-found raises."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("table still listed 120 s after DeleteTable")
        time.sleep(2)


def _read(ddb, table, pk):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A client sent to the address DescribeEndpoints names refuses a failed conditional put with the
    same code, message and old item as the regional client, and both see one unchanged table.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DescribeEndpoints.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_PutItem.html
    """
    regional = ctx.client("dynamodb")
    endpoints = regional.describe_endpoints()["Endpoints"]
    assert len(endpoints) == 1, f"expected one discovered endpoint, got {len(endpoints)}"
    discovered = ctx.client("dynamodb", endpoint_url=ctx.endpoint_url(endpoints[0]["Address"]))

    table = ctx.unique_name("sim2real-discrej-")
    regional.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _remove_table(regional, t))
    _until_active(discovered, table)

    first = {"pk": {"S": "order-1"}, "state": {"S": "open"}, "qty": {"N": "3"}}
    discovered.put_item(TableName=table, Item=first)
    seen = _read(regional, table, "order-1")
    assert seen == first, f"regional client read {seen!r} after the discovered client wrote {first!r}"

    clash = {"pk": {"S": "order-1"}, "state": {"S": "duplicate"}, "qty": {"N": "9"}}

    def conditional_put(client, item):
        return lambda: client.put_item(
            TableName=table,
            Item=item,
            ConditionExpression="attribute_not_exists(pk)",
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
        )

    via_discovered = _refusal(conditional_put(discovered, clash))
    assert via_discovered[:2] == _REFUSAL, (
        f"discovered client refusal {via_discovered[:2]!r}, expected {_REFUSAL!r}"
    )
    assert via_discovered[2] == first, f"refusal carried old item {via_discovered[2]!r}, not {first!r}"
    via_regional = _refusal(conditional_put(regional, clash))
    assert via_regional == via_discovered, (
        f"regional refusal {via_regional!r} differs from the discovered one {via_discovered!r}"
    )

    for name, client in (("discovered", discovered), ("regional", regional)):
        kept = _read(client, table, "order-1")
        assert kept == first, f"{name} client reads {kept!r} after the refused puts, not {first!r}"

    fresh = {"pk": {"S": "order-2"}, "state": {"S": "open"}, "qty": {"N": "1"}}
    conditional_put(discovered, fresh)()
    landed = _read(regional, table, "order-2")
    assert landed == fresh, f"the legal conditional put on a new key left {landed!r}, not {fresh!r}"

    pages = regional.get_paginator("scan").paginate(TableName=table, ConsistentRead=True)
    regional_keys = sorted(i["pk"]["S"] for p in pages for i in p["Items"])
    pages = discovered.get_paginator("scan").paginate(TableName=table, ConsistentRead=True)
    discovered_keys = sorted(i["pk"]["S"] for p in pages for i in p["Items"])
    assert regional_keys == discovered_keys == ["order-1", "order-2"], (
        f"scans disagree or hold the wrong keys: regional {regional_keys!r}, "
        f"discovered {discovered_keys!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
