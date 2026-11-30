"""ddb-wf-filtered-scan-page-can-be-empty-while-paging-continues."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-wf-filtered-scan-page-can-be-empty-while-paging-continues"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Scan Limit bounds items examined, not returned: a filtered page can be empty with a token.

    Following LastEvaluatedKey to exhaustion must still collect every matching item.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx)
    kwargs = {
        "FilterExpression": "#s = :want",
        "ExpressionAttributeNames": {"#s": "status"},
        "ExpressionAttributeValues": {":want": {"S": "processing"}},
    }

    pages, collected, empty_pages_with_token = [], [], 0
    start = None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        page = ddb.scan(TableName=name, Limit=1, ConsistentRead=True, **kwargs, **extra)
        pages.append((page["Count"], page["ScannedCount"], "LastEvaluatedKey" in page))
        collected.extend(page["Items"])
        assert page["ScannedCount"] <= 1, (
            f"page {len(pages)} examined {page['ScannedCount']!r} items under Limit=1; Limit bounds "
            f"the items EXAMINED"
        )
        if page["Count"] == 0 and "LastEvaluatedKey" in page:
            empty_pages_with_token += 1
        start = page.get("LastEvaluatedKey")
        if not start:
            break
        assert len(pages) <= len(_ITEMS) + 2, (
            f"paging did not terminate within {len(_ITEMS) + 2} pages: {pages!r}"
        )

    # On real AWS the page that consumed the last item still carries a
    # LastEvaluatedKey and a further empty page ends the walk; Scan only documents that an
    # absent LastEvaluatedKey ends it, so ending on the last item's page is accepted too.
    assert len(pages) == len(_ITEMS) + 1 or len(pages) == len(_ITEMS), (
        f"a Limit=1 walk of a {len(_ITEMS)}-item table took {len(pages)} pages ({pages!r}); "
        f"one page per item EXAMINED, plus at most one empty terminating page"
    )
    assert pages[-1] == (0, 0, False) or (
        len(pages) == len(_ITEMS) and pages[-1][1:] == (1, False)
    ), (
        f"the terminating page is {pages[-1]!r}, expected (0, 0, False) or the last item's page "
        f"without a token"
    )
    assert all(scanned == 1 and token for _c, scanned, token in pages[:-1]), (
        f"every page before the terminator must have examined exactly one item and carried a "
        f"token; the walk was {pages!r}"
    )
    assert empty_pages_with_token >= 1, (
        f"no page came back empty with a LastEvaluatedKey ({pages!r}); with one matching item in "
        f"{len(_ITEMS)} and Limit=1, at least one page must be empty and still continue"
    )
    matching = [i for i, _t, _w, s in _ITEMS if s == "processing"]
    assert sorted(i["id"]["S"] for i in collected) == sorted(matching), (
        f"the paged walk collected {sorted(i['id']['S'] for i in collected)!r}, expected "
        f"{sorted(matching)!r} -- following the token to exhaustion must lose nothing"
    )
    assert pages[-1][2] is False, (
        f"the final page still carried a LastEvaluatedKey ({pages!r}); exhaustion must drop it"
    )


def _seed(ctx) -> str:
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-page-")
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
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    for item_id, stamp, workflow, status in _ITEMS:
        ddb.put_item(TableName=name, Item={
            "id": {"S": item_id}, "timestamp": {"S": stamp},
            "workflowId": {"S": workflow}, "status": {"S": status},
        })
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
