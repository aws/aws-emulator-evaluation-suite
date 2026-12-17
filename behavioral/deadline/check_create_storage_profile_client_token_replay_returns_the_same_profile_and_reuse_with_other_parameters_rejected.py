"""create-storage-profile-client-token-replay-returns-the-same-profile-and-reuse-with-other-parameters-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-storage-profile-client-token-replay-returns-the-same-profile-and-reuse-with-other-parameters-rejected"
GROUP = "idempotency"
SERVICES = ["deadline"]

_PROFILE_ID = re.compile(r"^sp-[0-9a-f]{32}$")
_LOCATIONS = [{"name": "Plates", "path": "/mnt/plates", "type": "SHARED"}]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises on anything but a not-found answer."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")



def _profiles_named(dl, farm_id: str, display_name: str) -> list:
    """Every storage profile in the farm that carries ``display_name``, across all pages."""
    found = []
    token = None
    while True:
        page = dl.list_storage_profiles(farmId=farm_id, **({"nextToken": token} if token else {}))
        found += [p for p in page["storageProfiles"] if p["displayName"] == display_name]
        token = page.get("nextToken")
        if not token:
            return found


def _listed_ids(ctx, dl, farm_id: str, display_name: str, want: list) -> list:
    """Poll the listing until the ids under ``display_name`` equal ``want``; raise otherwise."""
    left = ctx.time_left()
    stop = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 30.0)))
    while True:
        ids = sorted(p["storageProfileId"] for p in _profiles_named(dl, farm_id, display_name))
        if ids == sorted(want):
            return ids
        if time.monotonic() > stop:
            raise AssertionError(
                f"{len(ids)} profile(s) named as sent are listed; expected {len(want)}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateStorageProfile resent with its client token and the same parameters returns the first
    profile and creates no second one; the token with another name is refused, and a fresh token
    with the same parameters creates a new profile.
    """
    dl = ctx.client("deadline")
    farm_id = dl.create_farm(
        displayName=ctx.unique_name("sim2real-farm-"), tags={"sim2real": CHECK}
    )["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm_id), f"CreateFarm returned farmId {farm_id!r}"

    display_name = ctx.unique_name("sim2real-sp-")
    request = {"farmId": farm_id, "displayName": display_name, "osFamily": "LINUX",
               "fileSystemLocations": _LOCATIONS}
    token = str(uuid.uuid4())
    first = dl.create_storage_profile(clientToken=token, **request)["storageProfileId"]
    ctx.on_cleanup(_teardown(
        lambda sid=first: dl.delete_storage_profile(farmId=farm_id, storageProfileId=sid),
        "ResourceNotFoundException",
    ))
    assert _PROFILE_ID.match(first), f"CreateStorageProfile returned {first!r}, not sp-<32 hex>"

    replay = dl.create_storage_profile(clientToken=token, **request)["storageProfileId"]
    ctx.on_cleanup(_teardown(
        lambda sid=replay: dl.delete_storage_profile(farmId=farm_id, storageProfileId=sid),
        "ResourceNotFoundException",
    ))
    assert replay == first, (
        f"the replay returned a different storage profile id ({replay!r}) than the first call"
    )
    _listed_ids(ctx, dl, farm_id, display_name, [first])

    renamed = dict(request, displayName=display_name + "-b")
    got = _refusal(lambda: dl.create_storage_profile(clientToken=token, **renamed))
    assert got == (
        "ValidationException",
        f"Request of CreateStorageProfile with client token {token} is not valid. Either specify "
        "the request with the original parameters or use a different client token.",
    ), f"reusing the token with another displayName answered {got!r}"
    assert _profiles_named(dl, farm_id, renamed["displayName"]) == [], (
        "the refused request created a profile under its displayName"
    )

    fresh = dl.create_storage_profile(clientToken=str(uuid.uuid4()), **request)["storageProfileId"]
    ctx.on_cleanup(_teardown(
        lambda sid=fresh: dl.delete_storage_profile(farmId=farm_id, storageProfileId=sid),
        "ResourceNotFoundException",
    ))
    assert _PROFILE_ID.match(fresh) and fresh != first, (
        f"a fresh token returned {'the first id' if fresh == first else repr(fresh)}; expected "
        "a new storage profile"
    )
    held = dl.get_storage_profile(farmId=farm_id, storageProfileId=first)
    assert (held["displayName"], held["osFamily"], held["fileSystemLocations"]) == (
        display_name, "LINUX", _LOCATIONS
    ), f"the first profile read back as {held!r}"
    _listed_ids(ctx, dl, farm_id, display_name, [first, fresh])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
