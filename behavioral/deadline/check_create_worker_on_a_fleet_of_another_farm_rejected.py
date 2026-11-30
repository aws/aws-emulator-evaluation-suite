"""create-worker-on-a-fleet-of-another-farm-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-worker-on-a-fleet-of-another-farm-rejected"
GROUP = "worker-registration"
SERVICES = ["deadline"]

_LABEL = {"sim2real": CHECK}
_WORKER_POLICY = "AWSDeadlineCloud-FleetWorker"


def _worker_policy_document(ctx) -> str:
    """The statements of the AWS-managed AWSDeadlineCloud-FleetWorker policy, as an inline policy."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "RunTasksPermissions",
                "Effect": "Allow",
                "Action": [
                    "deadline:AssumeFleetRoleForWorker",
                    "deadline:UpdateWorker",
                    "deadline:UpdateWorkerSchedule",
                    "deadline:BatchGetJobEntity",
                    "deadline:AssumeQueueRoleForWorker"
                ],
                "Resource": "*",
                "Condition": {
                    "StringEquals": {
                        "aws:PrincipalAccount": "${aws:ResourceAccount}"
                    }
                }
            }
        ]
    })


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A fleet is found only under the farm that owns it: registering a worker on it through another
    farm is refused as not found and adds no worker, while the owning farm registers one."""
    dl = ctx.client("deadline")
    farm = _farm(ctx, dl)
    stranger = _farm(ctx, dl)
    fleet = _fleet(ctx, dl, farm)

    def workers() -> set:
        pages = dl.get_paginator("list_workers").paginate(farmId=farm, fleetId=fleet)
        return {w["workerId"] for page in pages for w in page["workers"]}

    own = dl.create_worker(farmId=farm, fleetId=fleet, tags=_LABEL)["workerId"]
    ctx.on_cleanup(_quiet(lambda: dl.delete_worker(farmId=farm, fleetId=fleet, workerId=own),
                          "ResourceNotFoundException"))
    got = dl.get_worker(farmId=farm, fleetId=fleet, workerId=own)
    assert (got["farmId"], got["fleetId"], got["status"]) == (farm, fleet, "CREATED"), (
        f"the owning farm's worker should be CREATED on its fleet, got status {got['status']!r}"
    )
    listed = _until(workers, lambda ids: own in ids, "the registered worker listed", 60)
    assert listed == {own}, f"the fleet should list exactly its one worker, got {len(listed)}"

    try:
        stray = dl.create_worker(farmId=stranger, fleetId=fleet, tags=_LABEL)["workerId"]
    except ClientError as exc:
        refused = exc.response["Error"]
    else:
        ctx.on_cleanup(_quiet(lambda: dl.delete_worker(farmId=stranger, fleetId=fleet, workerId=stray),
                              "ResourceNotFoundException"))
        raise AssertionError("a worker was registered on a fleet through a farm that does not own it")
    assert refused["Code"] == "ResourceNotFoundException", (
        f"registering through another farm should not find the fleet, got {refused!r}"
    )
    message = refused["Message"]
    assert message.startswith("Resource of type fleet with id ") and message.endswith(" does not exist.") and (
        fleet in message
    ), (
        f"the not-found message should name the fleet type and id, got {message!r}"
    )
    assert workers() == {own}, "the refused registration must add no worker to the fleet"


def _quiet(undo, *absent: str):
    """A cleanup for ``undo``; only ``absent`` codes, the resource already gone, are tolerated."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _patient(call, *busy: str):
    """``call()`` repeated with growing pauses, at most eight times, while it answers a ``busy`` code."""
    pause = 2.0
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in busy or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 1.7, 20.0)
    raise AssertionError("unreachable")


def _until(read, ready, what: str, cap_s: float):
    """``read()`` until ``ready`` holds on its answer; past ``cap_s`` seconds, fail quoting the last one."""
    stop = time.monotonic() + cap_s
    while True:
        seen = read()
        if ready(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: still not so after {cap_s:.0f}s, last answer {seen!r}")
        time.sleep(2)


def _absent(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _farm(ctx, dl) -> str:
    farm = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_LABEL)["farmId"]
    ctx.on_cleanup(_quiet(lambda: _patient(lambda: dl.delete_farm(farmId=farm), "ConflictException"),
                          "ResourceNotFoundException"))
    ctx.on_cleanup(_log_sweep(ctx.client("logs"), f"/aws/deadline/{farm}/"))
    return farm


def _fleet(ctx, dl, farm: str) -> str:
    """An ACTIVE customer-managed fleet of ``farm`` with a worker role scoped to that farm."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dl-worker-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "credentials.deadline.amazonaws.com"},
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                      "ArnEquals": {"aws:SourceArn": f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm}"}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_WORKER_POLICY,
                        PolicyDocument=_worker_policy_document(ctx))
    ctx.on_cleanup(_quiet(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_WORKER_POLICY), "NoSuchEntity"))

    # A just-created role is retried until IAM lets Deadline Cloud see it.
    fleet = _patient(lambda: dl.create_fleet(
        farmId=farm, displayName=ctx.unique_name("sim2real-fleet-"), roleArn=role_arn, maxWorkerCount=2,
        configuration={"customerManaged": {"mode": "NO_SCALING", "workerCapabilities": {
            "vCpuCount": {"min": 1, "max": 4}, "memoryMiB": {"min": 1024, "max": 8192},
            "osFamily": "LINUX", "cpuArchitectureType": "x86_64"}}},
        tags=_LABEL), "ValidationException", "AccessDeniedException")["fleetId"]

    def drop_fleet() -> None:
        _patient(lambda: dl.delete_fleet(farmId=farm, fleetId=fleet), "ConflictException")
        _until(lambda: _absent(lambda: dl.get_fleet(farmId=farm, fleetId=fleet)), bool, "fleet deleted", 180)

    ctx.on_cleanup(_quiet(drop_fleet, "ResourceNotFoundException"))
    state = _until(lambda: dl.get_fleet(farmId=farm, fleetId=fleet)["status"],
                   lambda s: s != "CREATE_IN_PROGRESS", "fleet settled", 150)
    assert state == "ACTIVE", f"the fleet settled as {state!r}, not ACTIVE"
    return fleet


def _log_sweep(logs, prefix: str):
    """A cleanup deleting the farm's log groups until two reads in a row find none."""

    def go() -> None:
        clear = 0
        for _ in range(20):
            names = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
                logGroupNamePrefix=prefix) for g in page["logGroups"]]
            clear = clear + 1 if not names else 0
            if clear == 2:
                return
            for name in names:
                _quiet(lambda n=name: logs.delete_log_group(logGroupName=n), "ResourceNotFoundException")()
            time.sleep(2)
        raise AssertionError(f"log groups under {prefix} keep reappearing")

    return go


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
