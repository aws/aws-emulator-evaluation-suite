"""list-hosted-zones-single-item-pages-of-a-delegation-set-join-to-its-full-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-hosted-zones-single-item-pages-of-a-delegation-set-join-to-its-full-list"
GROUP = "pagination"
SERVICES = ["route53"]

_SET_ID = re.compile(r"^/delegationset/N[A-Z0-9]+$")
_ZONE_ID = re.compile(r"^/hostedzone/Z[A-Z0-9]+$")
_ZONE_COUNT = 3


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_set(r53, set_id: str) -> None:
    """Delete the delegation set once the zones that used it have released it."""
    delay = 1.0
    for attempt in range(8):
        try:
            r53.delete_reusable_delegation_set(Id=set_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchDelegationSet":
                return
            if code != "DelegationSetInUse" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _zone_ids(r53, set_id: str, **page) -> list[list[str]]:
    """Every page of ListHostedZones scoped to the delegation set, as lists of zone ids."""
    pages: list[list[str]] = []
    marker = None
    while True:
        kwargs = dict(DelegationSetId=set_id, **page)
        if marker is not None:
            kwargs["Marker"] = marker
        resp = r53.list_hosted_zones(**kwargs)
        pages.append([z["Id"] for z in resp["HostedZones"]])
        if not resp["IsTruncated"]:
            assert "NextMarker" not in resp, f"a final page still carried NextMarker: {resp!r}"
            return pages
        marker = resp["NextMarker"]
        assert len(pages) <= 2 * _ZONE_COUNT, f"paging did not end after {len(pages)} pages"


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListHostedZones scoped to one reusable delegation set, read one zone per page, returns the
    same zones as the one-page read, each once, with NextMarker naming the last zone on its page.
    """
    r53 = ctx.client("route53")

    created = r53.create_reusable_delegation_set(CallerReference=ctx.unique_name("sim2real-pgds-"))
    set_path = created["DelegationSet"]["Id"]
    ctx.on_cleanup(lambda sp=set_path: _delete_set(r53, sp))
    assert _SET_ID.match(set_path), f"delegation set id has an unexpected shape: {set_path!r}"
    set_id = set_path.split("/")[-1]

    own: list[str] = []
    for _ in range(_ZONE_COUNT):
        label = ctx.unique_name("sim2real-pgz-")
        zone = r53.create_hosted_zone(
            Name=f"{label}.zones.test",
            CallerReference=label,
            DelegationSetId=set_id,
            HostedZoneConfig={"Comment": "sim2real paging zone", "PrivateZone": False},
        )["HostedZone"]
        zone_id = zone["Id"]
        ctx.on_cleanup(_teardown(lambda zid=zone_id: r53.delete_hosted_zone(Id=zid), "NoSuchHostedZone"))
        assert _ZONE_ID.match(zone_id), f"hosted zone id has an unexpected shape: {zone_id!r}"
        own.append(zone_id)

    # A listing read moments after the creates converges; poll it until all three are present.
    deadline = time.monotonic() + 60
    while True:
        whole_pages = _zone_ids(r53, set_id, MaxItems="100")
        whole = [z for p in whole_pages for z in p]
        if set(whole) == set(own) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert len(whole_pages) == 1, f"three zones took {len(whole_pages)} pages at MaxItems 100"
    assert sorted(whole) == sorted(own), (
        f"the delegation set's listing held {len(whole)} zone(s): {len(set(own) - set(whole))} created "
        f"zone(s) missing, {len(set(whole) - set(own))} other zone(s) present"
    )

    first = r53.list_hosted_zones(DelegationSetId=set_id, MaxItems="1")
    assert first["MaxItems"] == "1", f"MaxItems echoed as {first['MaxItems']!r}"
    assert first["IsTruncated"] is True, f"one of three zones per page was not truncated: {first['IsTruncated']!r}"

    paged = _zone_ids(r53, set_id, MaxItems="1")
    assert [len(p) for p in paged] == [1, 1, 1], f"single-item pages held {[len(p) for p in paged]!r} zones"
    joined = [z for p in paged for z in p]
    assert len(set(joined)) == len(joined), f"a zone appeared on two pages: {len(joined)} ids, {len(set(joined))} distinct"
    assert joined == whole, "the single-item pages joined in a different order or set than the one-page read"

    # NextMarker is the bare id of the last zone on its page; the next page starts after it.
    marker = None
    for index in range(len(paged) - 1):
        kwargs = {"DelegationSetId": set_id, "MaxItems": "1"}
        if marker is not None:
            kwargs["Marker"] = marker
        page = r53.list_hosted_zones(**kwargs)
        if marker is not None:
            assert page["Marker"] == marker, "a page did not echo the Marker it was asked for"
        assert page["NextMarker"] == paged[index][-1].split("/")[-1], (
            f"page {index + 1}'s NextMarker did not name the last zone on that page"
        )
        marker = page["NextMarker"]
    last = r53.list_hosted_zones(DelegationSetId=set_id, MaxItems="1", Marker=marker)
    assert [z["Id"] for z in last["HostedZones"]] == paged[-1], (
        f"the page after the second zone's marker held {len(last['HostedZones'])} other zone(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
