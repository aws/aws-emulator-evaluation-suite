"""fleet-credentials-create-log-stream-outside-deadline-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fleet-credentials-create-log-stream-outside-deadline-rejected"
GROUP = "worker-credentials"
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


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; an answer instead fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _retire_worker(dl, farm: str, fleet: str, worker: str) -> None:
    if dl.get_worker(farmId=farm, fleetId=fleet, workerId=worker)["status"] not in ("CREATED", "STOPPED"):
        _retrying(lambda: dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STOPPED",
                                           capabilities=_CAPS), "ConflictException")
    _retrying(lambda: dl.delete_worker(farmId=farm, fleetId=fleet, workerId=worker), "ConflictException")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Fleet credentials a worker assumes may create a stream in the fleet's log group only through
    Deadline Cloud: their own CreateLogStream is refused and makes no stream, while the stream Deadline
    made when the worker started still takes their PutLogEvents.
    """
    dl, logs = ctx.client("deadline"), ctx.client("logs")
    farm = _farm(ctx, dl, logs)
    fleet, _ = _fleet(ctx, dl, farm)
    group = f"/aws/deadline/{farm}/{fleet}"
    worker = dl.create_worker(farmId=farm, fleetId=fleet, hostProperties=_HOST, tags=_TAGS)["workerId"]
    ctx.on_cleanup(_swallow_missing(lambda: _retire_worker(dl, farm, fleet, worker), "ResourceNotFoundException"))
    assert re.fullmatch(r"worker-[0-9a-f]{32}", worker), f"CreateWorker returned a worker id shaped {len(worker)} chars"
    fleet_creds = dl.assume_fleet_role_for_worker(farmId=farm, fleetId=fleet, workerId=worker)["credentials"]
    worker_dl, worker_logs = _session(ctx, "deadline", fleet_creds), _session(ctx, "logs", fleet_creds)
    started = _retrying(lambda: worker_dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker,
                                                status="STARTED", capabilities=_CAPS, hostProperties=_HOST),
                       "AccessDeniedException", "InvalidClientTokenId", "UnrecognizedClientException")
    assert started.get("log", {}).get("options", {}).get("logStreamName") == worker, (
        f"the started worker was given the log configuration {started.get('log')!r}"
    )

    direct = f"{worker}-direct"
    code, message = _refusal(lambda: worker_logs.create_log_stream(logGroupName=group, logStreamName=direct))
    assert code == "AccessDeniedException", f"the fleet credentials' own CreateLogStream answered {code!r}"
    # The caller between the two ends is the session AWS minted for the worker, so only its prefix is fixed.
    head = f"User: arn:aws:sts::{ctx.account}:assumed-role/"
    resource = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:log-stream:{direct}"
    tail = (f" is not authorized to perform: logs:CreateLogStream on resource: {resource} "
            "because no identity-based policy allows the logs:CreateLogStream action")
    assert message.startswith(head) and message.endswith(tail), (
        f"the CreateLogStream refusal message reads {message!r}, expected an assumed-role caller then {tail!r}"
    )
    stray = logs.describe_log_streams(logGroupName=group, logStreamNamePrefix=direct)["logStreams"]
    assert stray == [], f"the refused CreateLogStream left streams {[s['logStreamName'] for s in stray]!r}"

    line = f"render task heartbeat {uuid.uuid4()}"
    worker_logs.put_log_events(logGroupName=group, logStreamName=worker,
                               logEvents=[{"timestamp": int(time.time() * 1000), "message": line}])
    events = _poll(lambda: logs.get_log_events(logGroupName=group, logStreamName=worker,
                                               startFromHead=True)["events"], "the worker's event to be readable", 60)
    assert [e["message"] for e in events] == [line], (
        f"the worker's own stream holds {[e['message'] for e in events]!r}, expected only the line put there"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
