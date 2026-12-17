"""queue-reads-scheduling-only-while-a-fleet-association-serves-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-reads-scheduling-only-while-a-fleet-association-serves-it"
GROUP = "queue-scheduling"
SERVICES = ["deadline"]

_BUDGET_S = 900.0
_LABELS = {"sim2real": CHECK}
_HOST = {
    "vCpuCount": {"min": 1, "max": 8},
    "memoryMiB": {"min": 512, "max": 16384},
    "osFamily": "LINUX",
    "cpuArchitectureType": "x86_64",
}


def _shaped(value: str, prefix: str) -> str:
    """``value`` once it matches the documented ``<prefix>-`` plus 32 hex characters id shape."""
    assert re.fullmatch(rf"{prefix}-[0-9a-f]{{32}}", value), f"a {prefix} id reads {value!r}"
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    left = _BUDGET_S if left is None else left
    return max(5.0, min(want, left - 90.0))


def _until(read, ok, what: str, cap_s: float):
    """Read until ``ok(value)``; raise quoting the last value when ``cap_s`` passes."""
    end = time.monotonic() + cap_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached in {cap_s:.0f} s; last read {value!r}")
        time.sleep(2)


def _busy_retry(call, busy: tuple[str, ...], attempts: int = 10):
    """``call()`` retried with backoff while it answers one of the ``busy`` codes."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in busy or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 1.7, 20.0)
    raise AssertionError(f"no answer after {attempts} attempts")


def _absent(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _status(dl, farm_id: str, queue_id: str) -> str:
    return dl.get_queue(farmId=farm_id, queueId=queue_id)["status"]


def _listed(dl, farm_id: str) -> dict:
    """queueId -> status for every queue ListQueues returns on the farm."""
    found = {}
    for page in dl.get_paginator("list_queues").paginate(farmId=farm_id):
        for q in page["queues"]:
            found[q["queueId"]] = q["status"]
    return found


def _reap_logs(ctx, farm_id: str):
    """A cleanup removing the log groups Deadline Cloud creates for the farm's queues and fleets."""
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm_id}/"

    def reap() -> None:
        quiet = 0
        for _ in range(15):
            names = [g["logGroupName"]
                     for page in logs.get_paginator("describe_log_groups").paginate(
                         logGroupNamePrefix=prefix)
                     for g in page["logGroups"]]
            quiet = 0 if names else quiet + 1
            if quiet >= 2:
                return
            for n in names:
                _teardown(lambda n=n: logs.delete_log_group(logGroupName=n),
                          "ResourceNotFoundException")()
            time.sleep(2)
        raise AssertionError(f"log groups under {prefix} still present: {names!r}")

    return reap


def _fleet_role(ctx, farm_arn: str, farm_id: str) -> str:
    """A fleet role the credentials service assumes for this farm only, with worker actions on it."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dlsched-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "credentials.deadline.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnEquals": {"aws:SourceArn": farm_arn},
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "deadline:AssumeFleetRoleForWorker",
                    "deadline:UpdateWorker",
                    "deadline:UpdateWorkerSchedule",
                    "deadline:BatchGetJobEntity",
                    "deadline:AssumeQueueRoleForWorker",
                ],
                "Resource": f"{farm_arn}/*",
            },
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:GetLogEvents"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/deadline/{farm_id}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="fleet-worker", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="fleet-worker"), "NoSuchEntity"))
    return arn


def _queue(ctx, dl, farm_id: str) -> str:
    queue_id = dl.create_queue(
        farmId=farm_id, displayName=ctx.unique_name("sim2real-dlsched-q-"),
        jobRunAsUser={"runAs": "WORKER_AGENT_USER"}, tags=_LABELS,
    )["queueId"]

    def drop(q=queue_id) -> None:
        _busy_retry(lambda: dl.delete_queue(farmId=farm_id, queueId=q), ("ConflictException",))
        _until(lambda: _absent(lambda: dl.get_queue(farmId=farm_id, queueId=q)), bool,
               "queue deleted", 120)

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    _shaped(queue_id, "queue")
    return queue_id


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A queue reads IDLE until a fleet association serves it, SCHEDULING while the association
    exists, and IDLE again once it is deleted; an unserved queue on the same farm stays IDLE.
    """
    dl = ctx.client("deadline")

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-dlsched-farm-"),
                             tags=_LABELS)["farmId"]
    ctx.on_cleanup(_teardown(
        lambda: _busy_retry(lambda: dl.delete_farm(farmId=farm_id), ("ConflictException",)),
        "ResourceNotFoundException"))
    ctx.on_cleanup(_reap_logs(ctx, farm_id))
    _shaped(farm_id, "farm")
    farm_arn = f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm_id}"
    role_arn = _fleet_role(ctx, farm_arn, farm_id)

    served = _queue(ctx, dl, farm_id)
    unserved = _queue(ctx, dl, farm_id)

    # CreateFleet refuses a role IAM has not propagated yet.
    fleet_id = _busy_retry(lambda: dl.create_fleet(
        farmId=farm_id, displayName=ctx.unique_name("sim2real-dlsched-f-"), roleArn=role_arn,
        maxWorkerCount=1,
        configuration={"customerManaged": {"mode": "NO_SCALING", "workerCapabilities": _HOST}},
        tags=_LABELS,
    ), ("ValidationException", "AccessDeniedException"))["fleetId"]

    def drop_fleet(f=fleet_id) -> None:
        _busy_retry(lambda: dl.delete_fleet(farmId=farm_id, fleetId=f), ("ConflictException",))
        _until(lambda: _absent(lambda: dl.get_fleet(farmId=farm_id, fleetId=f)), bool,
               "fleet deleted", 180)

    ctx.on_cleanup(_teardown(drop_fleet, "ResourceNotFoundException"))
    _shaped(fleet_id, "fleet")
    fleet = _until(lambda: dl.get_fleet(farmId=farm_id, fleetId=fleet_id),
                   lambda f: f["status"] != "CREATE_IN_PROGRESS", "fleet settled", _cap(ctx, 180))
    assert fleet["status"] == "ACTIVE", f"the fleet settled at {fleet['status']!r}, not ACTIVE"

    before = {q: _status(dl, farm_id, q) for q in (served, unserved)}
    assert before == {served: "IDLE", unserved: "IDLE"}, (
        f"queues no fleet serves must read IDLE, got {sorted(before.values())!r}"
    )

    def association():
        return dl.get_queue_fleet_association(farmId=farm_id, queueId=served, fleetId=fleet_id)

    dl.create_queue_fleet_association(farmId=farm_id, queueId=served, fleetId=fleet_id)
    state = {"associated": True}

    def drop_association() -> None:
        if not state["associated"]:
            return
        dl.update_queue_fleet_association(farmId=farm_id, queueId=served, fleetId=fleet_id,
                                          status="STOP_SCHEDULING_AND_CANCEL_TASKS")
        _until(lambda: association()["status"], lambda s: s == "STOPPED", "association STOPPED", 180)
        dl.delete_queue_fleet_association(farmId=farm_id, queueId=served, fleetId=fleet_id)

    ctx.on_cleanup(_teardown(drop_association, "ResourceNotFoundException"))

    _until(lambda: _status(dl, farm_id, served), lambda s: s == "SCHEDULING",
           "the served queue reading SCHEDULING", _cap(ctx, 180))
    got = dl.get_queue(farmId=farm_id, queueId=served)
    assert (got["status"], got.get("blockedReason")) == ("SCHEDULING", None), (
        f"a served queue reads status {got['status']!r} with blockedReason {got.get('blockedReason')!r}"
    )
    still = [_status(dl, farm_id, unserved) for _ in range(3)]
    assert still == ["IDLE", "IDLE", "IDLE"], f"the unserved queue read {still!r} while the other served"
    listed = _until(lambda: _listed(dl, farm_id),
                    lambda m: m.get(served) == "SCHEDULING" and m.get(unserved) == "IDLE",
                    "ListQueues agreeing with GetQueue", _cap(ctx, 60))
    assert (listed[served], listed[unserved]) == ("SCHEDULING", "IDLE"), f"ListQueues read {listed!r}"

    dl.update_queue_fleet_association(farmId=farm_id, queueId=served, fleetId=fleet_id,
                                      status="STOP_SCHEDULING_AND_CANCEL_TASKS")
    _until(lambda: association()["status"], lambda s: s == "STOPPED", "association STOPPED",
           _cap(ctx, 180))
    dl.delete_queue_fleet_association(farmId=farm_id, queueId=served, fleetId=fleet_id)
    state["associated"] = False
    _until(lambda: _absent(association), bool, "the deleted association reading not found",
           _cap(ctx, 60))

    _until(lambda: _status(dl, farm_id, served), lambda s: s == "IDLE",
           "the queue reading IDLE once its only association is deleted", _cap(ctx, 180))
    listed = _until(lambda: _listed(dl, farm_id),
                    lambda m: m.get(served) == "IDLE" and m.get(unserved) == "IDLE",
                    "ListQueues reading both queues IDLE", _cap(ctx, 60))
    assert (listed[served], listed[unserved]) == ("IDLE", "IDLE"), f"ListQueues read {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
