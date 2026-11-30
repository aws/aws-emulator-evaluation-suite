"""list-geofences-rejects-unissued-next-token."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-geofences-rejects-unissued-next-token"
GROUP = "geofencing"
SERVICES = ["location"]

_FENCES = ["gate-a", "gate-b", "gate-c"]
_FORGED_TOKEN = "c2ltMnJlYWwtZm9yZ2VkLXBhZ2UtdG9rZW4="


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _listed(loc, collection: str) -> list[str]:
    ids: list[str] = []
    kwargs = {"CollectionName": collection}
    for _ in range(20):
        resp = loc.list_geofences(**kwargs)
        ids.extend(e["GeofenceId"] for e in resp["Entries"])
        if not resp.get("NextToken"):
            return sorted(ids)
        kwargs["NextToken"] = resp["NextToken"]
    raise AssertionError(f"ListGeofences kept paging; ids so far {ids!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListGeofences refuses a NextToken it never issued with ValidationException, while the
    token it did issue resumes the listing, and the collection's contents are unchanged.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointGeofencing_ListGeofences.html
    """
    loc = ctx.client("location")
    collection = ctx.unique_name("sim2real-behav-gftok-")
    loc.create_geofence_collection(
        CollectionName=collection,
        Description="sim2real geofence token refusal",
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(
            lambda: loc.delete_geofence_collection(CollectionName=collection),
            "ResourceNotFoundException",
        )
    )

    put = loc.batch_put_geofence(
        CollectionName=collection,
        Entries=[
            {
                "GeofenceId": fid,
                "Geometry": {"Circle": {"Center": [-122.40, 47.55 + n * 0.01], "Radius": 150.0}},
            }
            for n, fid in enumerate(_FENCES)
        ],
    )
    assert put["Errors"] == [], f"BatchPutGeofence reported errors: {put['Errors']!r}"

    deadline = time.monotonic() + 90
    while (seen := _listed(loc, collection)) != _FENCES:
        assert time.monotonic() < deadline, f"listing never reached {_FENCES!r}; saw {seen!r}"
        time.sleep(2)

    # Positive control: following the issued tokens one entry at a time yields each geofence once.
    first = loc.list_geofences(CollectionName=collection, MaxResults=1)
    issued = first.get("NextToken")
    assert issued, f"a one-entry page of three geofences carried no NextToken: {first!r}"
    walked = [e["GeofenceId"] for e in first["Entries"]]
    while issued:
        assert len(walked) <= len(_FENCES), f"issued tokens kept paging past every geofence: {walked!r}"
        page = loc.list_geofences(CollectionName=collection, MaxResults=1, NextToken=issued)
        walked.extend(e["GeofenceId"] for e in page["Entries"])
        issued = page.get("NextToken")
    assert sorted(walked) == _FENCES, f"the issued tokens walked {walked!r}, expected each of {_FENCES!r} once"

    code, message = _refusal(
        lambda: loc.list_geofences(CollectionName=collection, MaxResults=1, NextToken=_FORGED_TOKEN)
    )
    assert code == "ValidationException", f"a forged NextToken was refused with {code!r}: {message!r}"
    assert message == "'NextToken' must be a valid token.", f"forged NextToken refusal message was {message!r}"

    assert _listed(loc, collection) == _FENCES, "the collection changed across the refused call"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
