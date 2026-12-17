"""assume-fleet-role-for-worker-malformed-fleet-or-farm-id-rejected."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-fleet-role-for-worker-malformed-fleet-or-farm-id-rejected"
GROUP = "worker-credentials"
SERVICES = ["deadline"]

_TAGS = {"sim2real": CHECK}
_CAPABILITIES = {
    "amounts": [{"name": "amount.worker.vcpu", "value": 2.0}, {"name": "amount.worker.memory", "value": 4096.0}],
    "attributes": [{"name": "attr.worker.os.family", "values": ["linux"]},
                   {"name": "attr.worker.cpu.arch", "values": ["x86_64"]}],
}
_BAD_FLEET = "fleet-" + "G" * 32
_BAD_FARM = "farm-" + "G" * 32
_CREDENTIAL_KEYS = ["accessKeyId", "expiration", "secretAccessKey", "sessionToken"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """AssumeFleetRoleForWorker validates every path id: a fleet or farm id off its pattern is a
    ValidationException whose fieldList names that id, while the worker's real ids return credentials."""
    dl = ctx.client("deadline")
    farm = _new_farm(ctx, dl)
    fleet = _new_fleet(ctx, dl, farm)
    worker = _new_worker(ctx, dl, farm, fleet)

    cases = [("fleetId", "^fleet-[0-9a-f]{32}$", dict(farmId=farm, fleetId=_BAD_FLEET, workerId=worker)),
             ("farmId", "^farm-[0-9a-f]{32}$", dict(farmId=_BAD_FARM, fleetId=fleet, workerId=worker))]
    for field, pattern, ids in cases:
        got = _refusal(lambda ids=ids: dl.assume_fleet_role_for_worker(**ids))
        detail = f'string does not match regex "{pattern}"'
        assert (got["code"], got["message"], got.get("reason")) == (
            "ValidationException", f"Total 1 validation error found\n {field}\n {detail}", "FIELD_VALIDATION_FAILED",
        ), f"a malformed {field} answered {got!r}"
        assert got.get("fieldList") == [{"name": field, "message": detail}], (
            f"the fieldList for a malformed {field} is {got.get('fieldList')!r}"
        )

    creds = dl.assume_fleet_role_for_worker(farmId=farm, fleetId=fleet, workerId=worker)["credentials"]
    assert sorted(creds) == _CREDENTIAL_KEYS, f"the worker's real ids returned credential fields {sorted(creds)!r}"
    assert all(creds[k] for k in _CREDENTIAL_KEYS), "a returned credential field is empty"
    expires = creds["expiration"]
    now = datetime.datetime.now(datetime.timezone.utc)
    assert expires > now, f"the credentials expire at {expires.isoformat()}, not after {now.isoformat()}"


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo()`` succeeds or answers one of the resource's not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _again(call, *busy: str, tries: int = 8):
    """``call()``, retried with backoff while it answers a code in ``busy`` (IAM propagation, a settling farm)."""
    pause = 1.0
    for attempt in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in busy or attempt == tries - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    raise AssertionError("unreachable")


def _wait(read, done, what: str, budget_s: float):
    """Reads ``read()`` every 2 s until ``done(value)``; raises naming ``what`` and the last value on timeout."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _refusal(call) -> dict:
    """The error body ``call()`` is refused with, code and message included; an answer fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        body = {k: v for k, v in exc.response.items() if k not in ("Error", "ResponseMetadata")}
        return {"code": exc.response["Error"]["Code"], "message": exc.response["Error"]["Message"], **body}
    raise AssertionError(f"the request was expected to be refused but answered with keys {sorted(answer)!r}")


def _gone(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _new_farm(ctx, dl) -> str:
    """A farm of the check's own, deleted at the end with the log groups the service opens under it."""
    farm = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_TAGS)["farmId"]
    ctx.on_cleanup(_teardown(lambda: _again(lambda: dl.delete_farm(farmId=farm), "ConflictException"),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm), f"CreateFarm returned a farmId of length {len(farm)} off its pattern"
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm}/"

    def drop_logs() -> None:
        clean = 0
        for _ in range(15):
            names = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
                logGroupNamePrefix=prefix) for g in page["logGroups"]]
            for name in names:
                _teardown(lambda n=name: logs.delete_log_group(logGroupName=n), "ResourceNotFoundException")()
            clean = 0 if names else clean + 1
            if clean == 2:
                return
            time.sleep(2)
        raise AssertionError(f"{len(names)} log group(s) under the farm kept reappearing")

    ctx.on_cleanup(drop_logs)
    return farm


def _new_fleet(ctx, dl, farm: str, **extra) -> str:
    """An ACTIVE customer-managed Linux fleet of one worker; its role trusts Deadline Cloud for this farm."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dlworker-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "credentials.deadline.amazonaws.com"},
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                      "ArnEquals": {"aws:SourceArn": f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm}"}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["deadline:AssumeFleetRoleForWorker", "deadline:UpdateWorker", "deadline:UpdateWorkerSchedule"],
        "Resource": f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm}/*",
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="worker-agent", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="worker-agent"),
                             "NoSuchEntity"))
    shape = {"customerManaged": {"mode": "NO_SCALING", "workerCapabilities": {
        "vCpuCount": {"min": 1, "max": 4}, "memoryMiB": {"min": 1024, "max": 8192},
        "osFamily": "LINUX", "cpuArchitectureType": "x86_64"}}}
    # A just-created role reads as unusable to Deadline Cloud until IAM has propagated it.
    fleet = _again(lambda: dl.create_fleet(
        farmId=farm, displayName=ctx.unique_name("sim2real-fleet-"), roleArn=role_arn, maxWorkerCount=1,
        configuration=shape, tags=_TAGS, **extra), "ValidationException", "AccessDeniedException")["fleetId"]

    def drop_fleet() -> None:
        _again(lambda: dl.delete_fleet(farmId=farm, fleetId=fleet), "ConflictException")
        _wait(lambda: _gone(lambda: dl.get_fleet(farmId=farm, fleetId=fleet)), bool, "the fleet's deletion", 240)

    ctx.on_cleanup(_teardown(drop_fleet, "ResourceNotFoundException"))
    assert re.fullmatch(r"fleet-[0-9a-f]{32}", fleet), f"CreateFleet returned a fleetId of length {len(fleet)} off its pattern"
    _fleet_settled(dl, farm, fleet)
    return fleet


def _fleet_settled(dl, farm: str, fleet: str) -> None:
    status = _wait(lambda: dl.get_fleet(farmId=farm, fleetId=fleet)["status"],
                   lambda s: s not in ("CREATE_IN_PROGRESS", "UPDATE_IN_PROGRESS"), "the fleet settling", 180)
    assert status == "ACTIVE", f"the fleet settled in {status!r} rather than ACTIVE"


def _new_worker(ctx, dl, farm: str, fleet: str) -> str:
    """A worker registered in ``fleet``; cleanup stops it if it is connected, then deletes it."""
    worker = dl.create_worker(farmId=farm, fleetId=fleet, tags=_TAGS)["workerId"]

    def drop_worker() -> None:
        if _status(dl, farm, fleet, worker) not in ("CREATED", "STOPPED"):
            _again(lambda: dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STOPPED",
                                            capabilities=_CAPABILITIES), "ConflictException")
        _again(lambda: dl.delete_worker(farmId=farm, fleetId=fleet, workerId=worker), "ConflictException")

    ctx.on_cleanup(_teardown(drop_worker, "ResourceNotFoundException"))
    assert re.fullmatch(r"worker-[0-9a-f]{32}", worker), (
        f"CreateWorker returned a workerId of length {len(worker)} off its pattern"
    )
    return worker


def _status(dl, farm: str, fleet: str, worker: str) -> str:
    return dl.get_worker(farmId=farm, fleetId=fleet, workerId=worker)["status"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
