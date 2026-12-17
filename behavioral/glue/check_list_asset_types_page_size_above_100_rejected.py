"""list-asset-types-page-size-above-100-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-asset-types-page-size-above-100-rejected"
GROUP = "business-context"
SERVICES = ["glue"]

# Asset types AWS defines in every Data Catalog; the API reference example lists both.
_BUILT_IN = {"amazon::ReferenceLink", "amazon.glue::Table"}
_TOO_HIGH = (
    "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
    "Member must have value less than or equal to 100"
)
_TOO_LOW = (
    "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
    "Member must have value greater than or equal to 1"
)


def _refusal(call):
    """``(code, message)`` of the refusal ``call`` draws; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the page size was accepted, returning {len(answer.get('Items', []))} item(s)")


def _all_ids(glue, page_size: int) -> tuple[list[str], int]:
    """Every asset type id, read page by page at ``page_size``, and the number of pages read."""
    ids: list[str] = []
    kwargs = {"MaxResults": page_size}
    for pages in range(1, 21):
        page = glue.list_asset_types(**kwargs)
        items = page["Items"]
        assert len(items) <= page_size, (
            f"a MaxResults={page_size} page held {len(items)} items, more than it asked for"
        )
        ids.extend(item["Id"] for item in items)
        token = page.get("NextToken")
        if not token:
            return ids, pages
        kwargs["NextToken"] = token
    raise AssertionError(f"ListAssetTypes at MaxResults={page_size} still paging after 20 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAssetTypes accepts a page size of exactly 100 and refuses 101 and 1000 with the range
    message; a refused page size returns nothing, while 100 lists the built-in types and 1 returns
    one item of that listing.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_ListAssetTypes.html
    """
    glue = ctx.client("glue")
    unchecked = ctx.client("glue", config=Config(parameter_validation=False))

    at_limit, pages = _all_ids(glue, 100)
    missing = _BUILT_IN - set(at_limit)
    assert not missing, f"MaxResults=100 listed {len(at_limit)} types without {sorted(missing)!r}"
    assert len(at_limit) == len(set(at_limit)), (
        f"MaxResults=100 listed duplicate ids across {pages} page(s): {sorted(at_limit)!r}"
    )

    single = glue.list_asset_types(MaxResults=1)
    assert len(single["Items"]) == 1, f"MaxResults=1 returned {len(single['Items'])} items, expected 1"
    assert single["Items"][0]["Id"] in at_limit, (
        f"MaxResults=1 listed {single['Items'][0]['Id']!r}, which the full listing does not hold"
    )

    for size in (101, 1000):
        got = _refusal(lambda size=size: unchecked.list_asset_types(MaxResults=size))
        assert got == ("InvalidInputException", _TOO_HIGH), f"MaxResults={size} drew {got!r}"

    got = _refusal(lambda: unchecked.list_asset_types(MaxResults=0))
    assert got == ("InvalidInputException", _TOO_LOW), f"MaxResults=0 drew {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
