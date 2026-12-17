"""host-role-registers-a-worker-whose-fleet-credentials-write-its-log-stream."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "host-role-registers-a-worker-whose-fleet-credentials-write-its-log-stream"
GROUP = "worker-bootstrap"
SERVICES = ["deadline", "logs"]

_TAGS = {"sim2real": CHECK}
_CAPS = {
    "amounts": [{"name": "amount.worker.vcpu", "value": 4.0},
                {"name": "amount.worker.memory", "value": 4096.0}],
    "attributes": [{"name": "attr.worker.os.family", "values": ["linux"]},
                   {"name": "attr.worker.cpu.arch", "values": ["x86_64"]}],
}
_HOST = {"hostName": "render-node-01", "ipAddresses": {"ipV4Addresses": ["192.0.2.41"]}}


def _swallow_missing(undo, *codes: str):
    """Teardown that treats only the resource's own not-found ``codes`` as already deleted."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _poll(probe, what: str, budget_s: float):
    """Read ``probe`` every 2 s until it is truthy; fail naming ``what`` when ``budget_s`` is spent."""
    stop = time.monotonic() + budget_s
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"waited {budget_s:.0f}s for {what}")
        time.sleep(2)


def _retrying(call, *codes: str, attempts: int = 8):
    """``call()`` retried with backoff while it fails with one of ``codes`` (IAM propagation)."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("retry loop ended without an answer")


def _role(ctx, prefix: str, trust: dict, policy: dict) -> tuple[str, str]:
    iam = ctx.client("iam")
    name = ctx.unique_name(prefix)
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                                    "NoSuchEntity"))
    return name, arn


def _farm(ctx, dl, logs) -> str:
    """A farm, with the log groups the service opens under it removed after the farm is gone."""
    farm = dl.create_farm(displayName=ctx.unique_name("sim2real-xsvc-farm-"), tags=_TAGS)["farmId"]
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm), f"CreateFarm returned a farm id shaped {len(farm)} chars"
    prefix = f"/aws/deadline/{farm}/"

    def drop_groups() -> None:
        clear = 0
        for _ in range(12):
            names = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
                logGroupNamePrefix=prefix) for g in page["logGroups"]]
            for n in names:
                _swallow_missing(lambda n=n: logs.delete_log_group(logGroupName=n), "ResourceNotFoundException")()
            clear = 0 if names else clear + 1
            if clear == 2:
                return
            time.sleep(2)
        raise AssertionError(f"{len(names)} log group(s) under the farm kept reappearing")

    ctx.on_cleanup(drop_groups)
    ctx.on_cleanup(_swallow_missing(lambda: _retrying(lambda: dl.delete_farm(farmId=farm), "ConflictException"),
                                    "ResourceNotFoundException"))
    return farm


def _fleet(ctx, dl, farm: str) -> tuple[str, str]:
    """A customer-managed fleet whose role holds the documented worker and log-group permissions."""
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/deadline/{farm}/*"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "credentials.deadline.amazonaws.com"},
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                      "ArnEquals": {"aws:SourceArn": f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm}"}},
    }]}
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": "*",
         "Action": ["deadline:AssumeFleetRoleForWorker", "deadline:UpdateWorker", "deadline:UpdateWorkerSchedule",
                    "deadline:BatchGetJobEntity", "deadline:AssumeQueueRoleForWorker"],
         "Condition": {"StringEquals": {"aws:PrincipalAccount": "${aws:ResourceAccount}"}}},
        {"Effect": "Allow", "Action": "logs:CreateLogStream", "Resource": group_arn,
         "Condition": {"ForAnyValue:StringEquals": {"aws:CalledVia": ["deadline.amazonaws.com"]}}},
        {"Effect": "Allow", "Action": ["logs:PutLogEvents", "logs:GetLogEvents"], "Resource": group_arn},
    ]}
    role_name, role_arn = _role(ctx, "sim2real-xsvc-dlfleet-", trust, policy)
    fleet = _retrying(lambda: dl.create_fleet(
        farmId=farm, displayName=ctx.unique_name("sim2real-xsvc-fleet-"), roleArn=role_arn, maxWorkerCount=2,
        configuration={"customerManaged": {"mode": "NO_SCALING", "workerCapabilities": {
            "vCpuCount": {"min": 1, "max": 16}, "memoryMiB": {"min": 1024, "max": 32768},
            "osFamily": "LINUX", "cpuArchitectureType": "x86_64"}}},
        tags=_TAGS), "ValidationException", "AccessDeniedException")["fleetId"]
    assert re.fullmatch(r"fleet-[0-9a-f]{32}", fleet), f"CreateFleet returned a fleet id shaped {len(fleet)} chars"

    def gone() -> bool:
        try:
            dl.get_fleet(farmId=farm, fleetId=fleet)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    def remove() -> None:
        _retrying(lambda: dl.delete_fleet(farmId=farm, fleetId=fleet), "ConflictException")
        _poll(gone, "the fleet's deletion", 240)

    ctx.on_cleanup(_swallow_missing(remove, "ResourceNotFoundException"))
    status = _poll(lambda: (lambda s: None if s == "CREATE_IN_PROGRESS" else s)(
        dl.get_fleet(farmId=farm, fleetId=fleet)["status"]), "the fleet to finish creating", 180)
    assert status == "ACTIVE", f"the fleet settled as {status!r}, expected ACTIVE"
    return fleet, role_name


def _session(ctx, service: str, creds: dict):
    return ctx.client(service, creds={"aws_access_key_id": creds["accessKeyId"],
                                      "aws_secret_access_key": creds["secretAccessKey"],
                                      "aws_session_token": creds["sessionToken"]})


def _retire_worker(dl, farm: str, fleet: str, worker: str) -> None:
    if dl.get_worker(farmId=farm, fleetId=fleet, workerId=worker)["status"] not in ("CREATED", "STOPPED"):
        _retrying(lambda: dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STOPPED",
                                           capabilities=_CAPS), "ConflictException")
    _retrying(lambda: dl.delete_worker(farmId=farm, fleetId=fleet, workerId=worker), "ConflictException")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A host signed in as the worker host role registers a worker and trades it for fleet credentials;
    starting the worker gives it a stream named for it in the fleet's log group, and an event the fleet
    credentials put there is read back from that stream.
    """
    dl, logs, sts = ctx.client("deadline"), ctx.client("logs"), ctx.client("sts")
    farm = _farm(ctx, dl, logs)
    fleet, _ = _fleet(ctx, dl, farm)
    fleet_arn = f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm}/fleet/{fleet}"
    group = f"/aws/deadline/{farm}/{fleet}"

    host_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    host_policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["deadline:CreateWorker", "deadline:AssumeFleetRoleForWorker", "deadline:TagResource"],
        "Resource": [fleet_arn, f"{fleet_arn}/worker/*"]}]}
    _, host_arn = _role(ctx, "sim2real-xsvc-dlhost-", host_trust, host_policy)
    host = _retrying(lambda: sts.assume_role(RoleArn=host_arn, RoleSessionName="render-node-01"),
                     "AccessDenied")["Credentials"]
    host_dl = ctx.client("deadline", creds={"aws_access_key_id": host["AccessKeyId"],
                                            "aws_secret_access_key": host["SecretAccessKey"],
                                            "aws_session_token": host["SessionToken"]})

    worker = _retrying(lambda: host_dl.create_worker(farmId=farm, fleetId=fleet, hostProperties=_HOST,
                                                     tags=_TAGS), "AccessDeniedException")["workerId"]
    ctx.on_cleanup(_swallow_missing(lambda: _retire_worker(dl, farm, fleet, worker), "ResourceNotFoundException"))
    assert re.fullmatch(r"worker-[0-9a-f]{32}", worker), f"CreateWorker returned a worker id shaped {len(worker)} chars"
    seen = dl.get_worker(farmId=farm, fleetId=fleet, workerId=worker)
    assert (seen["status"], seen.get("hostProperties", {}).get("hostName")) == ("CREATED", _HOST["hostName"]), (
        f"the registered worker reads status {seen['status']!r} on host {seen.get('hostProperties')!r}"
    )

    fleet_creds = host_dl.assume_fleet_role_for_worker(farmId=farm, fleetId=fleet, workerId=worker)["credentials"]
    worker_dl, worker_logs = _session(ctx, "deadline", fleet_creds), _session(ctx, "logs", fleet_creds)
    started = _retrying(lambda: worker_dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker,
                                                        status="STARTED", capabilities=_CAPS, hostProperties=_HOST),
                        "AccessDeniedException", "InvalidClientTokenId", "UnrecognizedClientException")
    log = started.get("log", {})
    assert (log.get("logDriver"), log.get("options")) == (
        "awslogs", {"logGroupName": group, "logStreamName": worker}), (
        f"the started worker was pointed at {log!r}, expected the fleet group and a stream named for it"
    )

    streams = _poll(lambda: logs.describe_log_streams(logGroupName=group, logStreamNamePrefix=worker)["logStreams"],
                    "the worker's stream to be listed", 60)
    assert [s["logStreamName"] for s in streams] == [worker], (
        f"the fleet's group holds streams {[s['logStreamName'] for s in streams]!r} for the worker"
    )

    line = f"worker agent online {uuid.uuid4()}"
    worker_logs.put_log_events(logGroupName=group, logStreamName=worker,
                               logEvents=[{"timestamp": int(time.time() * 1000), "message": line}])
    events = _poll(lambda: logs.get_log_events(logGroupName=group, logStreamName=worker,
                                               startFromHead=True)["events"], "the worker's event to be readable", 60)
    assert [e["message"] for e in events] == [line], (
        f"the worker's stream holds {[e['message'] for e in events]!r}, expected only the line it put"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
