"""update-probe-packet-size-over-maximum-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-probe-packet-size-over-maximum-rejected"
GROUP = "validation"
SERVICES = ["networkmonitor"]

_PROBE_ID = re.compile(r"probe-[a-z0-9A-Z-]{21,64}")

_TAG = {"Key": "sim2real", "Value": "probe-update-size"}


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
    spec = [{"ResourceType": "vpc", "Tags": [_TAG, {"Key": "Name", "Value": ctx.unique_name("sim2real-nmupd-vpc-")}]}]
    vpc_id = ec2.create_vpc(CidrBlock="10.93.0.0/16", TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(_retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc_id)))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, f"no available zone in {ctx.region!r}"
    spec = [{"ResourceType": "subnet", "Tags": [_TAG, {"Key": "Name", "Value": ctx.unique_name("sim2real-nmupd-sn-")}]}]
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.93.4.0/24", AvailabilityZone=zones[0], TagSpecifications=spec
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


def _wait_settled(nm, monitor: str, probe_id: str, budget_s: float) -> str:
    """Read the probe until it leaves PENDING and UPDATING, or time runs out; returns its state."""
    deadline = time.monotonic() + budget_s
    while True:
        state = nm.get_probe(monitorName=monitor, probeId=probe_id)["state"]
        if state not in ("PENDING", "UPDATING") or time.monotonic() > deadline:
            return state
        time.sleep(2.0)


def _wait_size(nm, monitor: str, probe_id: str, want: int, budget_s: float) -> int:
    """Read the probe until its packetSize is ``want`` or time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        size = nm.get_probe(monitorName=monitor, probeId=probe_id)["packetSize"]
        if size == want or time.monotonic() > deadline:
            return size
        time.sleep(2.0)


def _refusal(fn):
    """The (Code, Message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _budget(ctx, cap: float, reserve: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - reserve))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateProbe refuses a packetSize of 8501, one above the documented maximum, and the probe
    keeps its size; the maximum itself, 8500, is accepted and read back by GetProbe."""
    ec2 = ctx.client("ec2")
    nm = ctx.client("networkmonitor")
    subnet_id = _own_subnet(ctx, ec2)
    subnet_arn = f"arn:aws:ec2:{ctx.region}:{ctx.account}:subnet/{subnet_id}"

    monitor = ctx.unique_name("sim2real-nmupd-mon-")
    nm.create_monitor(monitorName=monitor, aggregationPeriod=60, tags={"sim2real": "probe-update-size"})
    ctx.on_cleanup(_teardown(lambda: nm.delete_monitor(monitorName=monitor), "ResourceNotFoundException"))

    created = nm.create_probe(
        monitorName=monitor,
        probe={"sourceArn": subnet_arn, "destination": "10.93.4.200", "protocol": "ICMP", "packetSize": 64},
        tags={"sim2real": "probe-update-size"},
    )
    probe_id = created["probeId"]
    ctx.on_cleanup(lambda pid=probe_id: _remove_probe(nm, monitor, pid))
    assert _PROBE_ID.fullmatch(probe_id), f"CreateProbe returned probe id {probe_id!r}, outside the documented pattern"
    want_arn = f"arn:aws:networkmonitor:{ctx.region}:{ctx.account}:probe/{probe_id}"
    assert created["probeArn"] == want_arn, f"CreateProbe returned ARN {created['probeArn']!r}, expected {want_arn!r}"
    state = _wait_settled(nm, monitor, probe_id, _budget(ctx, 200.0, 90.0))
    assert state == "ACTIVE", f"the new probe settled in {state!r}, expected ACTIVE"

    code, message = _refusal(lambda: nm.update_probe(monitorName=monitor, probeId=probe_id, packetSize=8501))
    assert code == "BadRequestException", f"packetSize 8501 was refused with {code!r}: {message!r}"
    assert message == "Invalid request body", f"packetSize 8501 was refused with message {message!r}"
    kept = nm.get_probe(monitorName=monitor, probeId=probe_id)["packetSize"]
    assert kept == 64, f"after the refused update the probe reports packetSize {kept!r}, expected 64"

    nm.update_probe(monitorName=monitor, probeId=probe_id, packetSize=8500)
    size = _wait_size(nm, monitor, probe_id, 8500, _budget(ctx, 120.0, 90.0))
    assert size == 8500, f"after updating to the maximum GetProbe reports packetSize {size!r}, expected 8500"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
