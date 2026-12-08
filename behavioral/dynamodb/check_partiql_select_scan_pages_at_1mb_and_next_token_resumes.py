"""partiql-select-scan-pages-at-1mb-and-next-token-resumes."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'partiql-select-scan-pages-at-1mb-and-next-token-resumes'
GROUP = 'partiql-paging'
SERVICES = ['dynamodb']

_BLOB_BYTES = 380_000
_ROWS = 4
# Equal items of ~380 KB: two read 760 KB, under 1 MB, and the third crosses it, so a page ends
# with the third item read.
_FIRST_PAGE = 3


def _drop(ddb, name: str) -> None:
    """Delete the table once it can be deleted; an absent table is already gone."""
    try:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "CREATING":
            ddb.get_waiter("table_exists").wait(
                TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
            )
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _pages(ddb, statement: str, params: list | None = None) -> list[dict]:
    """Every response of a SELECT, following NextToken until the read is complete."""
    pages = []
    token = None
    for _ in range(_ROWS + 3):
        kwargs = {"Statement": statement, "ConsistentRead": True}
        if params:
            kwargs["Parameters"] = params
        if token:
            kwargs["NextToken"] = token
        page = ddb.execute_statement(**kwargs)
        pages.append(page)
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"the SELECT still returned a NextToken after {len(pages)} pages")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PartiQL SELECT over equal ~380 KB items ends its first page with the item whose read
    crosses 1 MB, even when it projects only the key, and its NextToken resumes so that every item
    is read exactly once; a WHERE that matches nothing still pages, filtering after the read."""
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pqpage-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    keys = {f"row-{n}" for n in range(_ROWS)}
    for key in sorted(keys):
        ddb.put_item(
            TableName=table,
            Item={"pk": {"S": key}, "payload": {"S": key[-1] * _BLOB_BYTES}},
        )

    # Four items of 380,000 bytes are about 1.5 MB, so no single 1 MB read can hold them all.
    keyed = _pages(ddb, f'SELECT pk FROM "{table}"')
    first = keyed[0]["Items"]
    assert keyed[0].get("NextToken"), (
        f"a key-only SELECT over ~1.5 MB returned {len(first)} items and no NextToken"
    )
    assert [len(page["Items"]) for page in keyed] == [_FIRST_PAGE, _ROWS - _FIRST_PAGE], (
        f"a key-only SELECT paged {[len(page['Items']) for page in keyed]!r} items, expected "
        f"{[_FIRST_PAGE, _ROWS - _FIRST_PAGE]!r}: the first page ends at the item crossing 1 MB"
    )
    assert all(set(item) == {"pk"} for page in keyed for item in page["Items"]), (
        "the key-only SELECT returned attributes beyond pk"
    )
    seen = [item["pk"]["S"] for page in keyed for item in page["Items"]]
    assert sorted(seen) == sorted(keys), (
        f"following NextToken read keys {sorted(seen)!r}, expected each of {sorted(keys)!r} once"
    )
    assert "NextToken" not in keyed[-1], "the final page of the SELECT still carried a NextToken"

    filtered = _pages(ddb, f"SELECT pk FROM \"{table}\" WHERE payload = 'never-stored'")
    assert filtered[0]["Items"] == [] and filtered[0].get("NextToken"), (
        f"a never-matching WHERE gave a first page of {len(filtered[0]['Items'])} items and "
        f"NextToken present={bool(filtered[0].get('NextToken'))}, expected an empty page that pages on"
    )
    matched = [item for page in filtered for item in page["Items"]]
    assert matched == [], f"a never-matching WHERE returned {matched!r}"

    hit = _pages(ddb, f'SELECT pk FROM "{table}" WHERE payload = ?', [{"S": "2" * _BLOB_BYTES}])
    hits = [item["pk"]["S"] for page in hit for item in page["Items"]]
    assert hits == ["row-2"], f"a WHERE matching one stored blob returned keys {hits!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
