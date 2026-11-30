"""update-table-vector-index-empty-search-schema-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-vector-index-empty-search-schema-rejected"
GROUP = "vector"
SERVICES = ["dynamodb"]

_INDEX_ACTIVE_TIMEOUT_S = 1200
_SETTLE_TIMEOUT_S = 900


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_when_idle(ddb, name, timeout_s=_SETTLE_TIMEOUT_S):
    """Delete the table once no vector index is still being built, then wait until it is gone."""
    deadline = time.monotonic() + timeout_s
    pause = 1.0
    while True:
        try:
            tbl = ddb.describe_table(TableName=name)["Table"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        busy = [v["IndexName"] for v in tbl.get("VectorIndexes") or []
                if v.get("IndexStatus") != "ACTIVE"]
        if tbl["TableStatus"] == "ACTIVE" and not busy:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{name} still building {busy!r} after {timeout_s}s; not deleted")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _create_action(search_schema):
    return {"Create": {
        "IndexName": "tenant-emb",
        "VectorAttribute": {"AttributeName": "emb"},
        "Dimensions": 3,
        "DistanceFunction": "EUCLIDEAN",
        "Projection": {"ProjectionType": "ALL"},
        "SearchSchema": search_schema,
    }}


_DEFINITIONS = [
    {"AttributeName": "docId", "AttributeType": "S"},
    {"AttributeName": "tenant", "AttributeType": "S"},
]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTable refuses a vector index whose SearchSchema is an empty list and adds none, and the
    same index with one HASH element is accepted and reaches ACTIVE with that schema.
    """
    # The SDK checks list lengths itself; switch that off so the service judges the empty list.
    ddb = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-ddb-vecss-")
    ddb.create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "docId", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "docId", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_when_idle(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    got = _refusal(lambda: ddb.update_table(
        TableName=table, AttributeDefinitions=_DEFINITIONS,
        VectorIndexUpdates=[_create_action([])],
    ))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '[]' at "
        "'vectorIndexUpdates.1.member.create.searchSchema' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    ), f"an empty SearchSchema answered {got!r}"
    after = ddb.describe_table(TableName=table)["Table"]
    assert not after.get("VectorIndexes"), (
        f"the refused update still added {after.get('VectorIndexes')!r}"
    )

    one = [{"AttributeName": "tenant", "SearchSchemaElementType": "HASH"}]
    ddb.update_table(TableName=table, AttributeDefinitions=_DEFINITIONS,
                     VectorIndexUpdates=[_create_action(one)])
    deadline = time.monotonic() + _INDEX_ACTIVE_TIMEOUT_S
    # The index builds in the background; the poll interval grows so a slow build costs few reads.
    pause = 1.0
    while True:
        tbl = ddb.describe_table(TableName=table)["Table"]
        found = [v for v in tbl.get("VectorIndexes") or [] if v.get("IndexName") == "tenant-emb"]
        assert found, f"the accepted vector index is not listed: {tbl.get('VectorIndexes')!r}"
        if found[0].get("IndexStatus") == "ACTIVE" and tbl["TableStatus"] == "ACTIVE":
            break
        assert time.monotonic() < deadline, (
            f"the vector index stayed {found[0].get('IndexStatus')!r} for {_INDEX_ACTIVE_TIMEOUT_S}s"
        )
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
    index = found[0]
    shape = (index["SearchSchema"], index["VectorAttribute"], index["Dimensions"],
             index["DistanceFunction"])
    assert shape == (one, {"AttributeName": "emb"}, 3, "EUCLIDEAN"), (
        f"the ACTIVE vector index describes as {shape!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
