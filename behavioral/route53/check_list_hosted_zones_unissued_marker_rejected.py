"""list-hosted-zones-unissued-marker-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-hosted-zones-unissued-marker-rejected"
GROUP = "pagination"
SERVICES = ["route53"]

_SET_ID = re.compile(r"^/delegationset/N[A-Z0-9]+$")
_ZONE_ID = re.compile(r"^/hostedzone/Z[A-Z0-9]+$")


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


def _remove_set(r53, set_id: str) -> None:
    """Delete the delegation set, waiting with backoff while a deleted zone still holds it."""
    pause = 1.0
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
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {len(result.get('HostedZones', []))} zone(s)")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListHostedZones refuses a Marker it never issued with InvalidInput, while the NextMarker it
    issued for the same listing returns the next zone.
    """
    r53 = ctx.client("route53")

    ds = r53.create_reusable_delegation_set(CallerReference=ctx.unique_name("sim2real-mkds-"))
    set_path = ds["DelegationSet"]["Id"]
    ctx.on_cleanup(lambda sp=set_path: _remove_set(r53, sp))
    assert _SET_ID.match(set_path), f"delegation set id has an unexpected shape: {set_path!r}"
    set_id = set_path.split("/")[-1]

    zones: list[str] = []
    for _ in range(2):
        label = ctx.unique_name("sim2real-mkz-")
        zone_id = r53.create_hosted_zone(
            Name=f"{label}.zones.test", CallerReference=label, DelegationSetId=set_id,
            HostedZoneConfig={"Comment": "sim2real marker zone", "PrivateZone": False},
        )["HostedZone"]["Id"]
        ctx.on_cleanup(_teardown(lambda zid=zone_id: r53.delete_hosted_zone(Id=zid), "NoSuchHostedZone"))
        assert _ZONE_ID.match(zone_id), f"hosted zone id has an unexpected shape: {zone_id!r}"
        zones.append(zone_id)

    # The listing converges after the creates; poll until both zones are listed.
    deadline = time.monotonic() + 60
    while True:
        first = r53.list_hosted_zones(DelegationSetId=set_id, MaxItems="1")
        if first["IsTruncated"] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert first["IsTruncated"] is True, "a one-item page of a two-zone delegation set was not truncated"
    issued = first["NextMarker"]
    assert re.match(r"^Z[A-Z0-9]+$", issued), f"NextMarker has an unexpected shape: {issued!r}"

    never_issued = ctx.unique_name("sim2real-marker-")
    code, message = _refusal(
        lambda: r53.list_hosted_zones(DelegationSetId=set_id, MaxItems="1", Marker=never_issued)
    )
    assert (code, message) == ("InvalidInput", "The specified marker is not valid."), (
        f"an unissued marker was refused with {(code, message)!r}"
    )

    second = r53.list_hosted_zones(DelegationSetId=set_id, MaxItems="1", Marker=issued)
    second_ids = [z["Id"] for z in second["HostedZones"]]
    assert second["Marker"] == issued, "the page did not echo the issued Marker"
    assert second["IsTruncated"] is False, "the second page of a two-zone listing was still truncated"
    first_ids = [z["Id"] for z in first["HostedZones"]]
    assert issued == first_ids[0].split("/")[-1], "NextMarker did not name the zone on its own page"
    assert len(second_ids) == 1 and second_ids != first_ids, (
        f"the issued marker's page held {len(second_ids)} zone(s), not the zone after the first page"
    )
    listed = {z["Id"] for z in first["HostedZones"]} | set(second_ids)
    assert listed == set(zones), f"the two pages held {len(listed & set(zones))} of the 2 created zones"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
