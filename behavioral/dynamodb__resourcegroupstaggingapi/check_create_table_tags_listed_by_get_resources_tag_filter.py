"""create-table-tags-listed-by-get-resources-tag-filter."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-tags-listed-by-get-resources-tag-filter"
GROUP = "tagging-discovery"
SERVICES = ["dynamodb", "resourcegroupstaggingapi"]

_INDEX_WAIT_S = 240.0


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until DynamoDB no longer describes it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _matches(rgt, filters: list) -> list:
    """Every dynamodb:table mapping GetResources returns for ``filters``, across all pages."""
    found = []
    pages = rgt.get_paginator("get_resources").paginate(
        TagFilters=filters, ResourceTypeFilters=["dynamodb:table"]
    )
    for page in pages:
        found.extend(page["ResourceTagMappingList"])
    return found


def _poll(read, done, what: str):
    """``read()`` once ``done`` holds for it; the tagging index is eventually consistent."""
    deadline = time.monotonic() + _INDEX_WAIT_S
    while True:
        value = read()
        if done(value):
            return value
        assert time.monotonic() < deadline, f"{what} did not settle in {_INDEX_WAIT_S}s: {value!r}"
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tags passed to CreateTable are indexed by the tagging API: a GetResources tag filter on
    one of them returns exactly that table's ARN with every tag the table was created with.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Tagging.Operations.html
    """
    ddb = ctx.client("dynamodb")
    rgt = ctx.client("resourcegroupstaggingapi")
    name = ctx.unique_name("sim2real-xsvc-ctags-")
    created_with = {
        "sim2real": CHECK,
        "sim2real-marker": name,
        "cost-centre": "Ledger Team/7",
    }

    arn = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": k, "Value": v} for k, v in created_with.items()],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(lambda: _drop_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    native = _poll(
        lambda: {t["Key"]: t["Value"] for t in ddb.list_tags_of_resource(ResourceArn=arn)["Tags"]},
        lambda got: got == created_with,
        "ListTagsOfResource on the new table",
    )
    assert native == created_with, f"DynamoDB lists the table's tags as {native!r}"

    marker = [{"Key": "sim2real-marker", "Values": [name]}]
    found = _poll(lambda: _matches(rgt, marker), lambda got: len(got) > 0, "GetResources")
    assert [m["ResourceARN"] for m in found] == [arn], (
        f"the marker tag filter matched {len(found)} resource(s), expected only the new table"
    )
    indexed = _poll(
        lambda: {t["Key"]: t["Value"] for m in _matches(rgt, marker) for t in m["Tags"]},
        lambda got: got == created_with,
        "the indexed tag set",
    )
    assert indexed == created_with, f"GetResources reports the table's tags as {indexed!r}"

    narrowed = _matches(rgt, marker + [{"Key": "cost-centre", "Values": ["Ledger Team/7"]}])
    assert [m["ResourceARN"] for m in narrowed] == [arn], (
        f"two ANDed tag filters the table satisfies matched {len(narrowed)} resource(s)"
    )
    miss = _matches(rgt, marker + [{"Key": "cost-centre", "Values": ["ledger team/7"]}])
    assert miss == [], (
        f"a filter value differing only in case matched {len(miss)} resource(s); "
        f"tag values are case sensitive"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
