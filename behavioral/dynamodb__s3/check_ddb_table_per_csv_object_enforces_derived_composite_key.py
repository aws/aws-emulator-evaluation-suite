"""ddb-table-per-csv-object-enforces-derived-composite-key."""

from __future__ import annotations

import csv
import io
import time

from behavioral_harness import tags

CHECK = "ddb-table-per-csv-object-enforces-derived-composite-key"
GROUP = "derived-schema"
SERVICES = ["dynamodb", "s3"]

# Deliberately different widths and different column NAMES: a check that seeds one file cannot catch
# an emulator that derives the schema once and reuses it for every object.
_SEED = {
    "orders.csv": (
        "order_id,customer_id,total_amount\n"
        "ORD001,CUST001,199.99\n"
        "ORD002,CUST002,349.50\n"
    ),
    "inventory.csv": ("product_id,warehouse_id,quantity\nPROD001,WH001,5\n"),
}


@tags("axis:happy-path", "cap:c1", "concern:e2e", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A composite key derived from one S3 object's header is the key PutItem against that table
    ENFORCES, not merely declares -- and a second object with different column names must derive a
    genuinely different table, not a copy of the first.
    """
    s3 = ctx.client("s3")
    ddb = ctx.client("dynamodb")

    bucket = ctx.unique_name("sim2real-scn-csvsrc-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))

    for key, body in _SEED.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body.encode())

    # Cardinality FIRST: a loop over an empty listing asserts nothing.
    keys = _list_keys(s3, bucket)
    assert keys == sorted(_SEED), (
        f"setup seeded {sorted(_SEED)} but listing the bucket returned {keys!r}"
    )

    created: list[str] = []
    for key in keys:
        # The header is read from the object S3 serves, so the derivation is driven by bucket content.
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()
        header = next(csv.reader(io.StringIO(body)))
        assert header == next(csv.reader(io.StringIO(_SEED[key]))), (
            f"GetObject {key!r} served header {header!r}, not the seeded one"
        )
        assert len(header) >= 3, f"{key!r} needs 3 columns to derive a composite key, got {header!r}"
        table = ctx.unique_name(f"sim2real-scn-{key[:-4]}-")
        ddb.create_table(
            TableName=table,
            AttributeDefinitions=[
                {"AttributeName": header[0], "AttributeType": "S"},
                {"AttributeName": header[1], "AttributeType": "S"},
            ],
            KeySchema=[
                {"AttributeName": header[0], "KeyType": "HASH"},
                {"AttributeName": header[1], "KeyType": "RANGE"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "reverse",
                    "KeySchema": [
                        {"AttributeName": header[1], "KeyType": "HASH"},
                        {"AttributeName": header[0], "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                }
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        ctx.on_cleanup(lambda t=table: _delete_table(ctx, t))
        created.append(table)

        desc = _poll_until(
            lambda t=table: ddb.describe_table(TableName=t)["Table"],
            lambda d: d.get("TableStatus") == "ACTIVE",
            timeout_s=180.0,
            interval_s=3.0,
            description=f"table {table} reaches ACTIVE",
        )

        # The schema came from THIS object's header, in order.
        schema = [(k["AttributeName"], k["KeyType"]) for k in desc["KeySchema"]]
        assert schema == [(header[0], "HASH"), (header[1], "RANGE")], (
            f"{table} was declared with a composite key over {header[:2]!r} but DescribeTable "
            f"reports {schema!r}"
        )
        gsis = desc.get("GlobalSecondaryIndexes") or []
        assert len(gsis) == 1, (
            f"{table} should carry exactly one GSI, got "
            f"{[g.get('IndexName') for g in gsis]!r}"
        )
        gsi = gsis[0]
        assert gsi["IndexName"] == "reverse", f"GSI name is {gsi['IndexName']!r}"
        gsi_schema = [(k["AttributeName"], k["KeyType"]) for k in gsi["KeySchema"]]
        assert gsi_schema == [(header[1], "HASH"), (header[0], "RANGE")], (
            f"the GSI on {table} must invert the base key, got {gsi_schema!r}"
        )
        assert gsi["Projection"] == {"ProjectionType": "KEYS_ONLY"}, (
            f"a KEYS_ONLY projection declares no NonKeyAttributes, so the Projection map must come "
            f"back as exactly that; got {gsi['Projection']!r}"
        )

        # Positive control: an item carrying both derived key attributes is accepted and readable,
        # so the rejection below is about the missing range key, not about every PutItem.
        ddb.put_item(TableName=table, Item={header[0]: {"S": "ctl"}, header[1]: {"S": "ctl"}})
        ctl = ddb.get_item(TableName=table, Key={header[0]: {"S": "ctl"}, header[1]: {"S": "ctl"}},
                           ConsistentRead=True)
        assert ctl.get("Item") == {header[0]: {"S": "ctl"}, header[1]: {"S": "ctl"}}, (
            f"the well-formed control item did not round-trip on {table}: {ctl.get('Item')!r}"
        )

        # ENFORCED, not merely declared: an item missing the derived range key is rejected. This is
        # the assertion no response envelope can carry.
        code, message = _error(
            lambda t=table, h=header: ddb.put_item(
                TableName=t, Item={h[0]: {"S": "no-range-key"}}
            )
        )
        expected_message = (
            f"One or more parameter values were invalid: Missing the key {header[1]} in the item"
        )
        assert (code, message) == ("ValidationException", expected_message), (
            f"{table} accepted an item with no {header[1]!r} range key (error was {code!r}: "
            f"{message!r}) -- the key derived from {key!r} is not being enforced"
        )

    assert len(created) == len(_SEED), (
        f"expected one table per seeded object, created {created!r} for {sorted(_SEED)!r}"
    )
    assert len(set(created)) == len(created), f"the tables are not distinct: {created!r}"


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel: an emulator accepting input
    real AWS rejects is the strongest signal there is.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _delete_table(ctx, table: str) -> None:
    """Teardown: a delete that fails for any reason other than the table already being gone raises,
    so the leak is reported rather than printed and swallowed."""
    from botocore.exceptions import ClientError

    try:
        ctx.client("dynamodb").delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _list_keys(s3, bucket: str) -> list[str]:
    """Every key, paginated. The account is shared, so page one is not the answer."""
    keys: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket; a failure raises."""
    s3 = ctx.client("s3")
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
        ]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
