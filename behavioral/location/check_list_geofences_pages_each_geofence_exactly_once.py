"""list-geofences-pages-each-geofence-exactly-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-geofences-pages-each-geofence-exactly-once"
GROUP = "geofencing"
SERVICES = ["location"]

_FENCE_IDS = [f"fence-{n:02d}" for n in range(5)]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(loc, collection: str, page_size: int) -> list[list[str]]:
    """Every page of ListGeofences, followed by hand through NextToken, as lists of ids."""
    pages: list[list[str]] = []
    kwargs = {"CollectionName": collection, "MaxResults": page_size}
    while True:
        resp = loc.list_geofences(**kwargs)
        pages.append([e["GeofenceId"] for e in resp["Entries"]])
        token = resp.get("NextToken")
        if not token:
            return pages
        assert len(pages) < 20, f"paging did not end after {len(pages)} pages: {pages!r}"
        kwargs["NextToken"] = token


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListGeofences at MaxResults=2 returns pages of at most two, each NextToken leads to the next
    page and the last page carries none, and the pages together hold every geofence exactly once.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointGeofencing_ListGeofences.html
    """
    loc = ctx.client("location")
    collection = ctx.unique_name("sim2real-behav-gfpage-")
    loc.create_geofence_collection(
        CollectionName=collection,
        Description="sim2real geofence paging",
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(
            lambda: loc.delete_geofence_collection(CollectionName=collection),
            "ResourceNotFoundException",
        )
    )

    entries = [
        {
            "GeofenceId": fid,
            "Geometry": {"Circle": {"Center": [-122.30 + n * 0.01, 47.60], "Radius": 200.0}},
        }
        for n, fid in enumerate(_FENCE_IDS)
    ]
    put = loc.batch_put_geofence(CollectionName=collection, Entries=entries)
    assert put["Errors"] == [], f"BatchPutGeofence reported errors: {put['Errors']!r}"
    assert sorted(s["GeofenceId"] for s in put["Successes"]) == _FENCE_IDS, (
        f"BatchPutGeofence stored {put['Successes']!r}, expected {_FENCE_IDS!r}"
    )

    # The listing converges on the stored set; each walk is graded for repeats as it is read.
    deadline = time.monotonic() + 90
    while True:
        pages = _walk(loc, collection, 2)
        flat = [fid for page in pages for fid in page]
        assert len(flat) == len(set(flat)), f"a geofence was listed twice across pages {pages!r}"
        if sorted(flat) == _FENCE_IDS:
            break
        assert time.monotonic() < deadline, (
            f"paged listing never reached {_FENCE_IDS!r}; last walk {pages!r}"
        )
        time.sleep(2)

    assert all(len(page) <= 2 for page in pages), f"a page exceeded MaxResults=2: {pages!r}"

    whole = loc.list_geofences(CollectionName=collection)
    assert "NextToken" not in whole, f"an unpaged listing of five still paged: {whole.get('NextToken')!r}"
    assert sorted(e["GeofenceId"] for e in whole["Entries"]) == sorted(flat), (
        f"the unpaged listing {whole['Entries']!r} disagrees with the paged one {pages!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
