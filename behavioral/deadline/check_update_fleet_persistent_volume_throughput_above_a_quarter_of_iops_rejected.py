"""update-fleet-persistent-volume-throughput-above-a-quarter-of-iops-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-fleet-persistent-volume-throughput-above-a-quarter-of-iops-rejected"
GROUP = "persistent-storage"
SERVICES = ["deadline"]

_TAG = {"sim2real": "smf-pv-ratio-update"}
_CAPS = {
    "vCpuCount": {"min": 2, "max": 4},
    "memoryMiB": {"min": 4096, "max": 8192},
    "osFamily": "LINUX",
    "cpuArchitectureType": "x86_64",
}
_IOPS = 6000
_START = {"mountPath": "/mnt/texture-cache", "sizeGiB": 12, "iops": _IOPS,
          "throughputMiB": 300, "lastUsedTtlHours": 4}
# At most 0.25 MiB/s of throughput per provisioned IOPS.
_THROUGHPUT_MAX = _IOPS // 4
_THROUGHPUT_OVER = _THROUGHPUT_MAX + 1


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _worker_role(ctx, iam) -> str:
    """A role the Deadline credential service may assume for this account's fleet workers."""
    name = ctx.unique_name("sim2real-smf-pvr-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "credentials.deadline.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    worker_actions = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["deadline:AssumeFleetRoleForWorker", "deadline:UpdateWorker",
                       "deadline:UpdateWorkerSchedule", "deadline:BatchGetJobEntity"],
            "Resource": "*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="worker-calls",
                        PolicyDocument=json.dumps(worker_actions))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="worker-calls"), "NoSuchEntity"))
    return arn


def _create_fleet(dl, **kwargs) -> str:
    """CreateFleet, retried while the new role has not reached the credential service yet."""
    delay = 2.0
    for attempt in range(10):
        try:
            return dl.create_fleet(**kwargs)["fleetId"]
        except ClientError as exc:
            err = exc.response["Error"]
            # The refusal names the role it could not assume, under either code.
            waiting = "Could not sts:AssumeRole" in err.get("Message", "")
            if not waiting or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _settled(dl, farm_id: str, fleet_id: str, budget_s: float = 300.0) -> dict:
    """GetFleet once the fleet has left every *_IN_PROGRESS status."""
    end = time.monotonic() + budget_s
    while True:
        fleet = dl.get_fleet(farmId=farm_id, fleetId=fleet_id)
        if not fleet["status"].endswith("_IN_PROGRESS"):
            return fleet
        if time.monotonic() > end:
            raise AssertionError(f"fleet still {fleet['status']!r} after {budget_s}s")
        time.sleep(2)


def _listed(dl, farm_id: str, fleet_id: str) -> dict:
    found = [f for page in dl.get_paginator("list_fleets").paginate(farmId=farm_id)
             for f in page["fleets"] if f["fleetId"] == fleet_id]
    assert len(found) == 1, f"ListFleets returned {len(found)} entries for the fleet"
    return found[0]


def _delete_fleet(dl, farm_id: str, fleet_id: str) -> None:
    try:
        # DeleteFleet is refused while an update is still in progress.
        _settled(dl, farm_id, fleet_id, budget_s=120.0)
        dl.delete_fleet(farmId=farm_id, fleetId=fleet_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    end = time.monotonic() + 120
    while time.monotonic() < end:
        try:
            dl.get_fleet(farmId=farm_id, fleetId=fleet_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("fleet still readable 120s after DeleteFleet")


def _reap_log_group(logs, name: str, budget_s: float = 30.0) -> None:
    end = time.monotonic() + budget_s
    absent = 0
    while absent < 2:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            _teardown(lambda: logs.delete_log_group(logGroupName=name),
                      "ResourceNotFoundException")()
        else:
            absent += 1
        if absent < 2:
            if time.monotonic() > end:
                raise AssertionError(f"log group {name!r} still present after {budget_s}s")
            time.sleep(2)




def _refusal(fn) -> dict:
    """The Error ``fn`` raises; an unexpected success raises too, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _volume(fleet: dict):
    return fleet["configuration"]["serviceManagedEc2"].get("persistentVolumeConfiguration")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateFleet refuses a persistent volume whose throughput exceeds a quarter of its IOPS and
    leaves the fleet's volume as it was; throughput at exactly a quarter is then applied.
    """
    dl = ctx.client("deadline")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _worker_role(ctx, iam)
    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-smf-pvr-farm-"), tags=_TAG)["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm_id), (
        f"CreateFarm returned a {len(farm_id)}-character farmId that is not farm- and 32 hex digits"
    )

    base = {"instanceCapabilities": _CAPS, "instanceMarketOptions": {"type": "spot"}}

    def _config(volume: dict) -> dict:
        return {"serviceManagedEc2": {**base, "persistentVolumeConfiguration": volume}}

    fleet_id = _create_fleet(
        dl, farmId=farm_id, displayName=ctx.unique_name("sim2real-smf-pvr-fleet-"),
        roleArn=role_arn, minWorkerCount=0, maxWorkerCount=0,
        configuration=_config(_START), tags=_TAG,
    )
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/deadline/{farm_id}/{fleet_id}"))
    ctx.on_cleanup(lambda: _delete_fleet(dl, farm_id, fleet_id))
    assert re.fullmatch(r"fleet-[0-9a-f]{32}", fleet_id), (
        f"CreateFleet returned a {len(fleet_id)}-character fleetId that is not fleet- and 32 hex digits"
    )

    created = _settled(dl, farm_id, fleet_id)
    assert created["status"] == "ACTIVE", f"new fleet settled at {created['status']!r}"
    assert _volume(created) == _START, f"created fleet volume is {_volume(created)!r}"

    over = {**_START, "throughputMiB": _THROUGHPUT_OVER}
    err = _refusal(lambda: dl.update_fleet(farmId=farm_id, fleetId=fleet_id, configuration=_config(over)))
    assert err["Code"] == "ValidationException", f"the update was refused with {err!r}"
    expected_msg = (
        "Invalid persistent volume configuration: Throughput (MiBps) to iops ratio of "
        f"{_THROUGHPUT_OVER / _IOPS:.6f} is too high; maximum is 0.250000 MiBps per iops"
    )
    assert err["Message"] == expected_msg, f"refusal message was {err['Message']!r}"

    unchanged = _settled(dl, farm_id, fleet_id)
    assert unchanged["status"] == "ACTIVE", f"refused update left the fleet {unchanged['status']!r}"
    assert _volume(unchanged) == _START, f"refused update changed the volume to {_volume(unchanged)!r}"

    at_max = {**_START, "throughputMiB": _THROUGHPUT_MAX}
    dl.update_fleet(farmId=farm_id, fleetId=fleet_id, configuration=_config(at_max))
    applied = _settled(dl, farm_id, fleet_id)
    assert applied["status"] == "ACTIVE", f"fleet settled at {applied['status']!r} after the update"
    assert _volume(applied) == at_max, f"GetFleet volume is {_volume(applied)!r}, expected {at_max!r}"
    listed = _volume(_listed(dl, farm_id, fleet_id))
    assert listed == at_max, f"ListFleets volume is {listed!r}, expected {at_max!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
