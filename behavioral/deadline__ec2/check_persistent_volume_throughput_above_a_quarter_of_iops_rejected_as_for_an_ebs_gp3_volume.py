"""persistent-volume-throughput-above-a-quarter-of-iops-rejected-as-for-an-ebs-gp3-volume."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "persistent-volume-throughput-above-a-quarter-of-iops-rejected-as-for-an-ebs-gp3-volume"
GROUP = "persistent-storage"
SERVICES = ["deadline", "ec2"]

_TAG = {"sim2real": "smf-pv-gp3-ratio"}
_CAPS = {
    "vCpuCount": {"min": 2, "max": 4},
    "memoryMiB": {"min": 4096, "max": 8192},
    "osFamily": "LINUX",
    "cpuArchitectureType": "x86_64",
}
_IOPS = 3000
# A gp3 volume allows at most 0.25 MiB/s of throughput per provisioned IOPS.
_THROUGHPUT_OK = _IOPS // 4
_THROUGHPUT_OVER = _THROUGHPUT_OK + 1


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
    name = ctx.unique_name("sim2real-smf-gp3-role-")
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




def _refusal(fn, on_success) -> dict:
    """The Error ``fn`` raises; a success is handed to ``on_success`` for cleanup, then raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    on_success(result)
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _delete_volume(ec2, volume_id: str) -> None:
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return
        raise
    ec2.get_waiter("volume_deleted").wait(VolumeIds=[volume_id],
                                          WaiterConfig={"Delay": 2, "MaxAttempts": 30})


def _gp3(ec2, zone: str, throughput: int) -> dict:
    return ec2.create_volume(
        AvailabilityZone=zone, Size=1, VolumeType="gp3", Iops=_IOPS, Throughput=throughput,
        TagSpecifications=[{"ResourceType": "volume",
                            "Tags": [{"Key": k, "Value": v} for k, v in _TAG.items()]}],
    )


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A fleet's persistent volume is an EBS gp3 volume, so it takes gp3's bound: throughput above
    a quarter of its IOPS is refused by CreateFleet as by EC2 CreateVolume, and a quarter is accepted.
    """
    dl = ctx.client("deadline")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the Region reports no available Availability Zone"

    volume_id = _gp3(ec2, zones[0], _THROUGHPUT_OK)["VolumeId"]
    ctx.on_cleanup(lambda vid=volume_id: _delete_volume(ec2, vid))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), (
        f"CreateVolume returned a {len(volume_id)}-character VolumeId that is not vol- and 8 to 17 hex digits"
    )
    ec2.get_waiter("volume_available").wait(VolumeIds=[volume_id],
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    vol = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]
    assert (vol["Iops"], vol["Throughput"]) == (_IOPS, _THROUGHPUT_OK), (
        f"gp3 volume reads back iops/throughput {(vol['Iops'], vol['Throughput'])!r}"
    )

    ec2_err = _refusal(
        lambda: _gp3(ec2, zones[0], _THROUGHPUT_OVER),
        lambda r: ctx.on_cleanup(lambda vid=r["VolumeId"]: _delete_volume(ec2, vid)),
    )
    assert ec2_err["Code"] == "InvalidParameterValue", f"EC2 refused with {ec2_err!r}"
    ec2_msg = (f"Throughput (MiBps) to iops ratio of {_THROUGHPUT_OVER / _IOPS:.6f} is too high; "
               "maximum is 0.250000 MiBps per iops")
    assert ec2_err["Message"] == ec2_msg, f"EC2 message was {ec2_err['Message']!r}"

    role_arn = _worker_role(ctx, iam)
    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-smf-gp3-farm-"), tags=_TAG)["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm_id), (
        f"CreateFarm returned a {len(farm_id)}-character farmId that is not farm- and 32 hex digits"
    )

    def _fleet_args(throughput: int) -> dict:
        volume = {"mountPath": "/mnt/shader-cache", "sizeGiB": 8, "iops": _IOPS,
                  "throughputMiB": throughput}
        return dict(
            farmId=farm_id, displayName=ctx.unique_name("sim2real-smf-gp3-fleet-"),
            roleArn=role_arn, minWorkerCount=0, maxWorkerCount=0, tags=_TAG,
            configuration={"serviceManagedEc2": {
                "instanceCapabilities": _CAPS, "instanceMarketOptions": {"type": "spot"},
                "persistentVolumeConfiguration": volume}},
        )

    def _own_fleet(fleet_id: str) -> None:
        ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/deadline/{farm_id}/{fleet_id}"))
        ctx.on_cleanup(lambda: _delete_fleet(dl, farm_id, fleet_id))

    fleet_id = _create_fleet(dl, **_fleet_args(_THROUGHPUT_OK))
    _own_fleet(fleet_id)
    assert re.fullmatch(r"fleet-[0-9a-f]{32}", fleet_id), (
        f"CreateFleet returned a {len(fleet_id)}-character fleetId that is not fleet- and 32 hex digits"
    )
    fleet = _settled(dl, farm_id, fleet_id)
    assert fleet["status"] == "ACTIVE", f"fleet at the bound settled at {fleet['status']!r}"
    pv = fleet["configuration"]["serviceManagedEc2"]["persistentVolumeConfiguration"]
    assert (pv["iops"], pv["throughputMiB"]) == (_IOPS, _THROUGHPUT_OK), f"fleet volume is {pv!r}"

    dl_err = _refusal(lambda: dl.create_fleet(**_fleet_args(_THROUGHPUT_OVER)),
                      lambda r: _own_fleet(r["fleetId"]))
    assert dl_err["Code"] == "ValidationException", f"CreateFleet refused with {dl_err!r}"
    dl_msg = f"Invalid persistent volume configuration: {ec2_msg}"
    assert dl_err["Message"] == dl_msg, f"CreateFleet message was {dl_err['Message']!r}"

    own = {f["fleetId"] for page in dl.get_paginator("list_fleets").paginate(farmId=farm_id)
           for f in page["fleets"]}
    assert own == {fleet_id}, f"the farm lists {len(own)} fleets, expected only the accepted one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
