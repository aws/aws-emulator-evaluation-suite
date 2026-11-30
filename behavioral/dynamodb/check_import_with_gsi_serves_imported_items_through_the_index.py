"""import-with-gsi-serves-imported-items-through-the-index."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-with-gsi-serves-imported-items-through-the-index"
GROUP = "import-from-s3"
SERVICES = ["dynamodb"]

_DONE = ("COMPLETED", "FAILED", "CANCELLED")
_INDEX = "by-team"
_ROWS = [("u-01", "red", "ann"), ("u-02", "blue", "bo"), ("u-03", "red", "cy"),
         ("u-04", "green", "di"), ("u-05", "red", "ed")]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-ddbgsi-").lower()
    req = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket refuses a LocationConstraint
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(_teardown(lambda: _purge(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _purge(s3, bucket: str) -> None:
    """Delete every object, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch})
    s3.delete_bucket(Bucket=bucket)


def _await_import(ddb, arn: str, budget_s: float) -> dict:
    """The import's description once its status is terminal; polls with a growing pause."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        desc = ddb.describe_import(ImportArn=arn)["ImportTableDescription"]
        if desc["ImportStatus"] in _DONE:
            return desc
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"import was still {desc['ImportStatus']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _end_import_then_delete(ddb, arn: str, table: str) -> None:
    _await_import(ddb, arn, 240.0)
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _indexes_once_active(ddb, table: str, budget_s: float) -> dict:
    """The table's global secondary indexes by name, once none is still being built."""
    deadline = time.monotonic() + budget_s
    while True:
        described = ddb.describe_table(TableName=table)["Table"]
        gsis = {g["IndexName"]: g for g in described.get("GlobalSecondaryIndexes", [])}
        states = {n: g["IndexStatus"] for n, g in gsis.items()}
        if all(v == "ACTIVE" for v in states.values()):
            return gsis
        if time.monotonic() > deadline:
            raise AssertionError(f"indexes were still {states!r} after {budget_s:.0f}s")
        time.sleep(2)


def _team_members(ddb, table: str, team: str) -> list[tuple[str, str]]:
    """Every (user, name) pair the index holds for ``team``, across pages."""
    found = []
    pages = ddb.get_paginator("query").paginate(
        TableName=table, IndexName=_INDEX,
        KeyConditionExpression="#team = :t",
        ExpressionAttributeNames={"#team": "team"},
        ExpressionAttributeValues={":t": {"S": team}},
    )
    for page in pages:
        found.extend((i["user"]["S"], i["handle"]["S"]) for i in page["Items"])
    return sorted(found)


def _index_converges(ddb, table: str, team: str, want: list, budget_s: float = 120.0) -> list:
    """Query the index until it returns ``want``; a GSI read is eventually consistent."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _team_members(ddb, table, team)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An import whose TableCreationParameters declare a global secondary index builds that index
    from the imported CSV rows, so a Query on it returns exactly the rows with that index key.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/S3DataImport.HowItWorks.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx, s3)
    table = ctx.unique_name("sim2real-ddbgsi-")

    csv = "user,team,handle\n" + "".join(f"{u},{t},{h}\n" for u, t, h in _ROWS)
    s3.put_object(Bucket=bucket, Key="staff/roster.csv", Body=csv.encode("utf-8"))

    started = ddb.import_table(
        S3BucketSource={"S3Bucket": bucket, "S3KeyPrefix": "staff/"},
        InputFormat="CSV",
        TableCreationParameters={
            "TableName": table,
            "AttributeDefinitions": [
                {"AttributeName": "user", "AttributeType": "S"},
                {"AttributeName": "team", "AttributeType": "S"},
            ],
            "KeySchema": [{"AttributeName": "user", "KeyType": "HASH"}],
            "BillingMode": "PAY_PER_REQUEST",
            "GlobalSecondaryIndexes": [{
                "IndexName": _INDEX,
                "KeySchema": [{"AttributeName": "team", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "INCLUDE", "NonKeyAttributes": ["handle"]},
            }],
        },
    )["ImportTableDescription"]
    arn = started["ImportArn"]
    ctx.on_cleanup(lambda a=arn, t=table: _end_import_then_delete(ddb, a, t))

    done = _await_import(ddb, arn, max(60.0, (ctx.time_left() or 900.0) - 180.0))
    counts = (done["ImportStatus"], done["ImportedItemCount"], done.get("ErrorCount", 0))
    assert counts == ("COMPLETED", 5, 0), (
        f"(status, imported, errors) was {counts!r}, expected ('COMPLETED', 5, 0)"
    )

    gsis = _indexes_once_active(ddb, table, 120.0)
    assert set(gsis) == {_INDEX}, f"the imported table has indexes {sorted(gsis)!r}"
    gsi = gsis[_INDEX]
    assert gsi["Projection"] == {"ProjectionType": "INCLUDE", "NonKeyAttributes": ["handle"]}, (
        f"the index projection is {gsi['Projection']!r}"
    )

    want_red = sorted((u, h) for u, t, h in _ROWS if t == "red")
    red = _index_converges(ddb, table, "red", want_red)
    assert red == want_red, f"the index returned {red!r} for team red, expected {want_red!r}"
    green = _index_converges(ddb, table, "green", [("u-04", "di")])
    assert green == [("u-04", "di")], f"the index returned {green!r} for team green"
    purple = _team_members(ddb, table, "purple")
    assert purple == [], f"the index returned {purple!r} for a team no row carries"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
