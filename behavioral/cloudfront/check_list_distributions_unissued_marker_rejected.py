"""list-distributions-unissued-marker-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-distributions-unissued-marker-rejected"
GROUP = "pagination"
SERVICES = ["cloudfront"]

#: A disabled distribution becomes deletable once it reports Deployed, which takes minutes.
_DELETE_BUDGET_S = 1500.0
#: Shaped like a distribution id; a read below proves it names no distribution.
_NEVER_ISSUED = "EZZZZZZZZZZZZZ"


def _spec(ref: str) -> dict:
    """A disabled distribution in front of a reserved-domain origin it never contacts."""
    return {
        "CallerReference": ref,
        "Comment": ref,
        "Enabled": False,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "unused",
            "DomainName": "example.com",
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
            },
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "unused",
            "ViewerProtocolPolicy": "https-only",
            "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
            "MinTTL": 0,
        },
    }


def _remove_when_deployed(cf, did: str) -> None:
    """Wait for the disabled distribution to deploy, then delete it; anything else raises."""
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
            raise AssertionError(f"{did} still not Deployed after {_DELETE_BUDGET_S}s")
        # poll-interval: a deploy takes minutes; a 30 s read keeps the call count low.
        time.sleep(30)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a response with keys {sorted(result)!r}")


def _own_ids(cf, own: set[str], marker: str | None = None) -> list[str]:
    """The check's own ids, in listing order, over every page from ``marker`` on.

    A foreign id another caller deletes between pages makes its NextMarker unresolvable; the walk
    then starts again from ``marker``, a bounded number of times.
    """
    for _ in range(3):
        ids: list[str] = []
        kw: dict = {} if marker is None else {"Marker": marker}
        for _ in range(50):
            try:
                page = cf.list_distributions(**kw)["DistributionList"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "InvalidArgument" and kw.get("Marker") not in own:
                    break
                raise
            assert page["Marker"] == kw.get("Marker", ""), (
                f"a page echoed Marker {page['Marker']!r}, sent {kw.get('Marker')!r}"
            )
            ids.extend(i["Id"] for i in page.get("Items") or [] if i["Id"] in own)
            if not page["IsTruncated"]:
                return ids
            kw = {"Marker": page["NextMarker"]}
        else:
            raise AssertionError("ListDistributions did not end in 50 pages")
    raise AssertionError("a foreign NextMarker was refused on three walks in a row")


def _issued_owned_marker(cf, own: set[str]) -> str:
    """Page one item at a time until a page's NextMarker is an owned id, and return it.

    Every one-item page must name its only item as NextMarker; a foreign marker deleted between
    pages restarts the walk, a bounded number of times.
    """
    for _ in range(3):
        kw: dict = {"MaxItems": "1"}
        for _ in range(30):
            try:
                page = cf.list_distributions(**kw)["DistributionList"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "InvalidArgument" and kw.get("Marker") not in own:
                    break
                raise
            items = [i["Id"] for i in page.get("Items") or []]
            assert page["IsTruncated"] and len(items) == 1 and page["NextMarker"] == items[0], (
                f"a one-item page before an owned id: truncated {page['IsTruncated']!r}, "
                f"NextMarker {page.get('NextMarker')!r}, {len(items)} item(s)"
            )
            if items[0] in own:
                return items[0]
            kw = {"MaxItems": "1", "Marker": items[0]}
        else:
            raise AssertionError("no owned id was issued as NextMarker in 30 one-item pages")
    raise AssertionError("a foreign NextMarker was refused on three walks in a row")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListDistributions refuses a Marker naming no distribution with InvalidArgument, while an
    issued NextMarker or another existing id of the same form resumes the listing after that id.
    """
    cf = ctx.client("cloudfront")
    owned: list[str] = []
    for _ in range(3):
        ref = ctx.unique_name("sim2real-behav-cfmark-")
        did = cf.create_distribution_with_tags(DistributionConfigWithTags={
            "DistributionConfig": _spec(ref),
            "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
        })["Distribution"]["Id"]
        ctx.on_cleanup(lambda d=did: _remove_when_deployed(cf, d))
        assert re.fullmatch(r"E[0-9A-Z]{12,13}", did), f"distribution id {did!r} is not E + 12-13 chars"
        owned.append(did)

    own = set(owned)
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60))
    deadline = time.monotonic() + cap
    while set(order := _own_ids(cf, own)) != own:
        if time.monotonic() > deadline:
            raise AssertionError(f"the listing holds {order!r} of the owned {sorted(own)!r}")
        time.sleep(2)
    assert len(order) == len(own), f"the listing names an owned id twice: {order!r}"

    gone = _refusal(lambda: cf.get_distribution(Id=_NEVER_ISSUED))
    assert gone == ("NoSuchDistribution", "The specified distribution does not exist."), (
        f"reading the never-issued id answered {gone!r}"
    )

    issued = _issued_owned_marker(cf, own)
    assert issued == order[0], (
        f"the first owned id issued as NextMarker is position {order.index(issued)} of the owned order"
    )
    after_issued = _own_ids(cf, own, issued)
    assert after_issued == order[1:], (
        f"Marker=<issued NextMarker> resumed with owned {after_issued!r}, expected {order[1:]!r}"
    )

    after_own = _own_ids(cf, own, order[1])
    assert after_own == order[2:], (
        f"Marker=<second owned id> resumed with owned {after_own!r}, expected {order[2:]!r}"
    )

    got = _refusal(lambda: cf.list_distributions(Marker=_NEVER_ISSUED, MaxItems="1"))
    assert got == ("InvalidArgument", "Marker must be a valid Distribution Id"), (
        f"a Marker naming no distribution answered {got!r}"
    )

    again = _own_ids(cf, own, issued)
    assert again == after_issued, (
        f"after the refusal the issued Marker resumed with {again!r}, before with {after_issued!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
