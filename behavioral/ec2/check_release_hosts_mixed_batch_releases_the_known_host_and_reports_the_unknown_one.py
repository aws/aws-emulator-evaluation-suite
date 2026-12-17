"""release-hosts-mixed-batch-releases-the-known-host-and-reports-the-unknown-one."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "release-hosts-mixed-batch-releases-the-known-host-and-reports-the-unknown-one"
GROUP = "dedicated-hosts"
SERVICES = ["ec2"]

# Host types tried in turn: Dedicated Host capacity and per-family allowances differ by zone.
_HOST_TYPES = ("c5.large", "m5.large", "r5.large")
# A well-formed host id in the short (8 hex digit) form, which no host in the account carries.
_UNKNOWN = "h-1a2b3c4d"


def _allocate(ec2, zones: list[str], name: str) -> str:
    """Allocate one idle host, moving to the next zone or type on a capacity or allowance refusal."""
    refusals = []
    for zone in zones[:2]:
        for host_type in _HOST_TYPES:
            try:
                ids = ec2.allocate_hosts(
                    InstanceType=host_type, Quantity=1, AvailabilityZone=zone, AutoPlacement="off",
                    TagSpecifications=[{"ResourceType": "dedicated-host", "Tags": [
                        {"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}],
                )["HostIds"]
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code not in ("HostLimitExceeded", "InsufficientHostCapacity", "InsufficientCapacity"):
                    raise
                refusals.append((zone, host_type, code))
                continue
            assert len(ids) == 1, f"AllocateHosts with Quantity 1 returned {len(ids)} host ids"
            return ids[0]
    raise AssertionError(f"no zone and host type could be allocated: {refusals!r}")


def _host_state(ec2, host_id: str) -> str:
    hosts = ec2.describe_hosts(HostIds=[host_id])["Hosts"]
    assert len(hosts) == 1, f"DescribeHosts for the allocated host returned {len(hosts)} hosts"
    return hosts[0]["State"]


def _await_released(ec2, host_id: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = _host_state(ec2, host_id)
        if last == "released":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"host never reached 'released' in {budget_s:.0f}s; last {last!r}")
        time.sleep(2)


def _release(ec2, host_id: str) -> None:
    """Release the host; a host the read already shows released is done, anything else raises."""
    if _host_state(ec2, host_id) == "released":
        return
    resp = ec2.release_hosts(HostIds=[host_id])
    if host_id not in resp["Successful"]:
        raise AssertionError(f"releasing the host in cleanup failed: {resp['Unsuccessful']!r}")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """One ReleaseHosts call naming an idle host and an unknown id releases the host and reports
    the unknown id in Unsuccessful as Client.InvalidHostID.NotFound; a repeat release succeeds.
    """
    ec2 = ctx.client("ec2")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the region reports no available zone"

    host_id = _allocate(ec2, zones, ctx.unique_name("sim2real-relhost-"))
    ctx.on_cleanup(lambda: _release(ec2, host_id))
    assert re.fullmatch(r"h-[0-9a-f]{17}", host_id), f"AllocateHosts returned an id of {len(host_id)} chars"
    assert _host_state(ec2, host_id) == "available", "the newly allocated host is not 'available'"

    resp = ec2.release_hosts(HostIds=[host_id, _UNKNOWN])
    assert resp["Successful"] == [host_id], (
        f"the idle host must be released by the mixed call; Successful held {len(resp['Successful'])} "
        f"id(s), the host among them: {host_id in resp['Successful']}"
    )
    failed = [(u["ResourceId"], u["Error"]["Code"], u["Error"]["Message"]) for u in resp["Unsuccessful"]]
    expected = [(_UNKNOWN, "Client.InvalidHostID.NotFound",
                 f"The specified Dedicated host IDs ['{_UNKNOWN}'] do not exist.")]
    assert failed == expected, f"Unsuccessful must name only the unknown id, got {failed!r}"

    # The partial success is real: an independent read shows the host released.
    _await_released(ec2, host_id, 300)

    # Releasing the released host again is answered as a success and changes nothing.
    again = ec2.release_hosts(HostIds=[host_id])
    assert (again["Successful"], again["Unsuccessful"]) == ([host_id], []), (
        f"a repeat release of the released host answered Successful of {len(again['Successful'])} "
        f"id(s) and Unsuccessful {again['Unsuccessful']!r}"
    )
    assert _host_state(ec2, host_id) == "released", "the host left 'released' after a repeat release"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
