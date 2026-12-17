"""list-distributions-small-pages-match-full-listing."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-distributions-small-pages-match-full-listing"
GROUP = "pagination"
SERVICES = ["cloudfront"]

#: How many distributions the check owns, so a one-item page size spans several pages.
_OWNED = 3
#: A disabled distribution becomes deletable once it reports Deployed, which takes minutes.
_DELETE_BUDGET_S = 1500.0


def _config(ref: str) -> dict:
    """A disabled distribution whose reserved-domain origin is never fetched."""
    return {
        "CallerReference": ref,
        "Comment": ref,
        "Enabled": False,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "reserved-origin",
            "DomainName": "example.com",
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
            },
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "reserved-origin",
            "ViewerProtocolPolicy": "https-only",
            "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
            "MinTTL": 0,
        },
    }


def _retire(cf, did: str) -> None:
    """Delete a disabled distribution once it reports Deployed; a failure raises."""
    deadline = time.monotonic() + _DELETE_BUDGET_S
    while True:
        try:
            got = cf.get_distribution(Id=did)
            if got["Distribution"]["Status"] == "Deployed":
                cf.delete_distribution(Id=did, IfMatch=got["ETag"])
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"distribution {did} did not reach Deployed in {_DELETE_BUDGET_S}s")
        # poll-interval: a deploy takes minutes; a 30 s read keeps the call count low.
        time.sleep(30)


def _walk(cf, page_size: str | None, mine: set[str]) -> tuple[list[str], list[dict]]:
    """Every distribution id over all pages at ``page_size``, and each page's list header.

    A foreign id another caller deletes between pages makes its NextMarker unresolvable; the walk
    then starts over, a bounded number of times.
    """
    for _ in range(3):
        ids: list[str] = []
        pages: list[dict] = []
        marker = None
        for _ in range(200):
            kw = {} if page_size is None else {"MaxItems": page_size}
            if marker is not None:
                kw["Marker"] = marker
            try:
                page = cf.list_distributions(**kw)["DistributionList"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "InvalidArgument" and marker not in mine:
                    break
                raise
            items = page.get("Items") or []
            pages.append({"sent": marker, "items": [i["Id"] for i in items], **{
                k: page.get(k) for k in ("Marker", "MaxItems", "IsTruncated", "NextMarker", "Quantity")
            }})
            ids.extend(i["Id"] for i in items)
            if not page["IsTruncated"]:
                return ids, pages
            marker = page["NextMarker"]
        else:
            raise AssertionError(f"ListDistributions at MaxItems={page_size!r} did not end in 200 pages")
    raise AssertionError(f"a foreign NextMarker at MaxItems={page_size!r} was refused on three walks")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging ListDistributions one or two items at a time yields the owned distributions in the
    full-size listing's order, none twice, and every truncated page's NextMarker is its last Id.
    """
    cf = ctx.client("cloudfront")
    owned: list[str] = []
    for _ in range(_OWNED):
        ref = ctx.unique_name("sim2real-behav-cfpage-")
        made = cf.create_distribution_with_tags(DistributionConfigWithTags={
            "DistributionConfig": _config(ref),
            "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
        })["Distribution"]
        did = made["Id"]
        ctx.on_cleanup(lambda d=did: _retire(cf, d))
        assert re.fullmatch(r"E[0-9A-Z]{12,13}", did), f"distribution id {did!r} is not E + 12-13 chars"
        owned.append(did)
    mine = set(owned)

    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60))
    deadline = time.monotonic() + cap
    while True:
        full, _ = _walk(cf, None, mine)
        own_full = [i for i in full if i in mine]
        if set(own_full) == mine:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the full listing holds {own_full!r} of the owned {sorted(mine)!r}")
        time.sleep(2)
    assert len(own_full) == _OWNED, f"the full listing names an owned id twice: {own_full!r}"

    for size in ("1", "2"):
        ids, pages = _walk(cf, size, mine)
        own_paged = [i for i in ids if i in mine]
        assert own_paged == own_full, (
            f"MaxItems={size} pages joined to owned {own_paged!r}; the full listing has {own_full!r}"
        )
        floor = -(-_OWNED // int(size))
        assert len(pages) >= floor, (
            f"MaxItems={size} walked {len(pages)} page(s) over {_OWNED} owned distributions; "
            f"at most {size} per page needs at least {floor}"
        )
        assert any(p["IsTruncated"] for p in pages), f"no MaxItems={size} page was truncated"
        for p in pages:
            assert p["MaxItems"] == int(size), f"a page echoed MaxItems {p['MaxItems']!r}, sent {size}"
            assert len(p["items"]) <= int(size), (
                f"a MaxItems={size} page held {len(p['items'])} item(s)"
            )
            assert p["Marker"] == (p["sent"] or ""), (
                f"a page echoed Marker {p['Marker']!r}, sent {p['sent']!r}"
            )
            assert p["Quantity"] == len(p["items"]), (
                f"MaxItems={size} page held {len(p['items'])} item(s) with Quantity {p['Quantity']!r}"
            )
            if p["IsTruncated"]:
                assert len(p["items"]) == int(size), (
                    f"a truncated MaxItems={size} page held {len(p['items'])} item(s)"
                )
                assert p["items"] and p["NextMarker"] == p["items"][-1], (
                    f"a truncated page's NextMarker {p['NextMarker']!r} is not its last id "
                    f"of {p['items']!r}"
                )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
