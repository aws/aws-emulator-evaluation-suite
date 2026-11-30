"""list-geofences-pages-every-just-put-geofence-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-geofences-pages-every-just-put-geofence-once"
GROUP = "geofencing"
SERVICES = ["location"]

_NOT_FOUND = "ResourceNotFoundException"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _square(lon: float, lat: float, half: float) -> list:
    """A counter-clockwise closed ring around (lon, lat)."""
    return [[
        [lon - half, lat - half], [lon + half, lat - half], [lon + half, lat + half],
        [lon - half, lat + half], [lon - half, lat - half],
    ]]


def _pages(loc, collection: str) -> list:
    """Every page of ListGeofences at one entry per page."""
    pages = []
    kwargs = {"CollectionName": collection, "MaxResults": 1}
    while True:
        page = loc.list_geofences(**kwargs)
        pages.append(page["Entries"])
        token = page.get("NextToken")
        if not token:
            return pages
        kwargs["NextToken"] = token


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Geofences put just before a ListGeofences call are all listed, each exactly once across
    single-entry pages, as ACTIVE and with the geometry and properties they were written with.
    """
    loc = ctx.client("location")
    collection = ctx.unique_name("sim2real-loc-gflist-")
    loc.create_geofence_collection(CollectionName=collection, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda c=collection: loc.delete_geofence_collection(CollectionName=c), _NOT_FOUND))

    written = {
        "depot-north": (_square(-122.30, 47.65, 0.01), {"zone": "north"}),
        "depot-south": (_square(-122.30, 47.55, 0.01), {"zone": "south"}),
        "depot-east": (_square(-122.20, 47.60, 0.01), {"zone": "east"}),
    }
    for gid, (rings, props) in written.items():
        loc.put_geofence(CollectionName=collection, GeofenceId=gid,
                         Geometry={"Polygon": rings}, GeofenceProperties=props)

    deadline = time.monotonic() + min(60.0, ctx.time_left() or 60.0)
    while True:
        pages = _pages(loc, collection)
        listed = [e for page in pages for e in page]
        ids = [e["GeofenceId"] for e in listed]
        if set(ids) >= set(written) and all(e["Status"] == "ACTIVE" for e in listed):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after 60s ListGeofences listed {[(e['GeofenceId'], e['Status']) for e in listed]!r}, "
                f"expected all of {sorted(written)!r} ACTIVE"
            )
        time.sleep(2)

    assert all(len(page) <= 1 for page in pages), (
        f"MaxResults=1 returned pages of sizes {[len(p) for p in pages]!r}"
    )
    assert sorted(ids) == sorted(written), (
        f"paging listed {sorted(ids)!r}, expected each of {sorted(written)!r} exactly once"
    )
    for entry in listed:
        rings, props = written[entry["GeofenceId"]]
        assert entry["Geometry"].get("Polygon") == rings, (
            f"{entry['GeofenceId']} listed geometry {entry['Geometry']!r}, expected polygon {rings!r}"
        )
        assert entry.get("GeofenceProperties") == props, (
            f"{entry['GeofenceId']} listed properties {entry.get('GeofenceProperties')!r}, "
            f"expected {props!r}"
        )

    got = loc.get_geofence(CollectionName=collection, GeofenceId="depot-east")
    assert got["Geometry"].get("Polygon") == written["depot-east"][0], (
        f"GetGeofence returned geometry {got['Geometry']!r} for depot-east"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
