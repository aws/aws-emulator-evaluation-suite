"""create-probe-reused-client-token-keeps-first-parameters."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-probe-reused-client-token-keeps-first-parameters"
GROUP = "idempotency"
SERVICES = ["networkmonitor"]

_PROBE_ID = re.compile(r"probe-[a-z0-9A-Z-]{21,64}")

_TAG = {"Key": "sim2real", "Value": "probe-token-reuse"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_dependency(undo, attempts: int = 8):
    """Run a network delete, backing off while a probe's interfaces are still being released."""

    def run_undo() -> None:
        delay = 2.0
        for attempt in range(attempts):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code.endswith(".NotFound"):
                    return
                if code != "DependencyViolation" or attempt == attempts - 1:
                    raise
            time.sleep(delay)
            delay = min(delay * 2, 30.0)

    return run_undo


def _own_subnet(ctx, ec2) -> str:
    """A VPC and subnet of the check's own; returns the subnet id."""
    spec = [{"ResourceType": "vpc", "Tags": [_TAG, {"Key": "Name", "Value": ctx.unique_name("sim2real-nmreuse-vpc-")}]}]
    vpc_id = ec2.create_vpc(CidrBlock="10.92.0.0/16", TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(_retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc_id)))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, f"no available zone in {ctx.region!r}"
    spec = [{"ResourceType": "subnet", "Tags": [_TAG, {"Key": "Name", "Value": ctx.unique_name("sim2real-nmreuse-sn-")}]}]
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.92.4.0/24", AvailabilityZone=zones[0], TagSpecifications=spec
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet_id)))
    return subnet_id


def _remove_probe(nm, monitor: str, probe_id: str, budget_s: float = 240.0) -> None:
    """Delete a probe once it has left PENDING, then wait until GetProbe no longer finds it."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = nm.get_probe(monitorName=monitor, probeId=probe_id)["state"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state not in ("PENDING", "DELETING"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"probe stayed {state!r} for {budget_s}s; it could not be deleted")
        time.sleep(2.0)
    nm.delete_probe(monitorName=monitor, probeId=probe_id)
    while True:
        try:
            nm.get_probe(monitorName=monitor, probeId=probe_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"probe was still readable {budget_s}s after DeleteProbe")
        time.sleep(2.0)


def _probe_ids(nm, monitor: str, want: str, budget_s: float) -> set:
    """The probe ids GetMonitor lists, read until the expected id appears."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = {p["probeId"] for p in nm.get_monitor(monitorName=monitor)["probes"]}
        if want in ids or time.monotonic() > deadline:
            return ids
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateProbe reusing a clientToken with a different destination answers with the first probe
    and its original destination; no second probe is created and the first is not changed."""
    ec2 = ctx.client("ec2")
    nm = ctx.client("networkmonitor")
    subnet_id = _own_subnet(ctx, ec2)
    subnet_arn = f"arn:aws:ec2:{ctx.region}:{ctx.account}:subnet/{subnet_id}"

    monitor = ctx.unique_name("sim2real-nmreuse-mon-")
    nm.create_monitor(monitorName=monitor, aggregationPeriod=60, tags={"sim2real": "probe-token-reuse"})
    ctx.on_cleanup(_teardown(lambda: nm.delete_monitor(monitorName=monitor), "ResourceNotFoundException"))

    token = ctx.unique_name("sim2real-nmreuse-token-")
    spec = {"sourceArn": subnet_arn, "destination": "10.92.4.200", "protocol": "ICMP", "packetSize": 120}
    first = nm.create_probe(monitorName=monitor, probe=dict(spec), clientToken=token,
                            tags={"sim2real": "probe-token-reuse"})
    first_id = first["probeId"]
    ctx.on_cleanup(lambda pid=first_id: _remove_probe(nm, monitor, pid))
    assert _PROBE_ID.fullmatch(first_id), f"CreateProbe returned probe id {first_id!r}, outside the documented pattern"
    want_arn = f"arn:aws:networkmonitor:{ctx.region}:{ctx.account}:probe/{first_id}"
    assert first["probeArn"] == want_arn, f"CreateProbe returned ARN {first['probeArn']!r}, expected {want_arn!r}"

    changed = dict(spec, destination="10.92.4.201")
    again = nm.create_probe(monitorName=monitor, probe=changed, clientToken=token,
                            tags={"sim2real": "probe-token-reuse"})
    again_id = again["probeId"]
    if again_id != first_id:
        ctx.on_cleanup(lambda pid=again_id: _remove_probe(nm, monitor, pid))

    assert again_id == first_id, f"the reused token returned probe {again_id!r}, not {first_id!r}"
    assert again["probeArn"] == first["probeArn"], (
        f"the reused token returned ARN {again['probeArn']!r}, not {first['probeArn']!r}"
    )
    assert again["destination"] == spec["destination"], (
        f"the reused token answered destination {again['destination']!r}, expected {spec['destination']!r}"
    )

    left = ctx.time_left()
    listed = _probe_ids(nm, monitor, first_id, 60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    assert listed == {first_id}, f"the monitor lists probes {sorted(listed)!r}, expected only {first_id!r}"
    read = nm.get_probe(monitorName=monitor, probeId=first_id)
    assert read["destination"] == spec["destination"], (
        f"the first probe's destination became {read['destination']!r}, expected {spec['destination']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
