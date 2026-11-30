"""assume-fleet-role-for-a-worker-the-fleet-never-had-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-fleet-role-for-a-worker-the-fleet-never-had-rejected"
GROUP = "worker-credentials"
SERVICES = ["deadline"]

_LABEL = {"sim2real": CHECK}
_HOST = {
    "amounts": [{"name": "amount.worker.vcpu", "value": 2.0},
                {"name": "amount.worker.memory", "value": 2048.0}],
    "attributes": [{"name": "attr.worker.os.family", "values": ["linux"]},
                   {"name": "attr.worker.cpu.arch", "values": ["x86_64"]}],
}
_PHANTOM = "worker-" + "0" * 32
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


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _ignore_missing(undo):
    """Cleanup wrapper: a ResourceNotFoundException means already gone, anything else raises."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return go


def _patient(call, *, while_codes: tuple[str, ...], tries: int = 8):
    """Run ``call`` again with growing pauses while it answers one of ``while_codes``."""
    pause = 1.5
    for n in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in while_codes or n == tries - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    raise AssertionError("unreachable")


def _until(read, ok, label: str, limit_s: float, step_s: float = 2.0):
    """Read until ``ok(value)``; raise naming the last value when ``limit_s`` passes."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label} not seen within {limit_s:.0f}s; last read {value!r}")
        time.sleep(step_s)


def _absent(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_farm_log_groups(ctx, farm_id: str):
    """Cleanup removing the log groups the service opened under this farm's prefix."""
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm_id}/"

    def go() -> None:
        quiet = 0
        for _ in range(15):
            found = [g["logGroupName"]
                     for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix)
                     for g in page["logGroups"]]
            quiet = quiet + 1 if not found else 0
            if quiet == 2:
                return
            for group in found:
                _ignore_missing(lambda g=group: logs.delete_log_group(logGroupName=g))()
            time.sleep(2)
        raise AssertionError(f"log groups under the farm prefix kept coming back: {len(found)} left")

    return go


def _make_farm(ctx, dl) -> tuple[str, str]:
    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-afr-farm-"), tags=_LABEL)["farmId"]
    ctx.on_cleanup(_ignore_missing(
        lambda: _patient(lambda: dl.delete_farm(farmId=farm_id), while_codes=("ConflictException",))))
    ctx.on_cleanup(_drop_farm_log_groups(ctx, farm_id))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm_id), (
        f"CreateFarm returned a farm id of length {len(farm_id)} not shaped farm-<32 hex>"
    )
    # GetFarm returns no ARN; the fleet role's SourceArn condition names the farm in ARN form.
    return farm_id, f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm_id}"


def _make_fleet_role(ctx, farm_arn: str) -> tuple[str, str]:
    """A role only Deadline Cloud's credentials service may assume, and only for this farm."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-afr-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "credentials.deadline.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                      "ArnEquals": {"aws:SourceArn": farm_arn}},
    }]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _unless_no_such_entity(lambda: iam.delete_role(RoleName=role)))
    # CreateFleet refuses a role that cannot call the worker APIs; the inline worker policy grants them.
    iam.put_role_policy(RoleName=role, PolicyName=_WORKER_POLICY,
                        PolicyDocument=_worker_policy_document(ctx))
    ctx.on_cleanup(lambda: _unless_no_such_entity(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_WORKER_POLICY)))
    return role, arn


def _unless_no_such_entity(undo) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _make_fleet(ctx, dl, farm_id: str, role_arn: str) -> str:
    """A customer-managed fleet, waited to ACTIVE; its cleanup waits until the fleet is gone."""
    fleet_id = _patient(lambda: dl.create_fleet(
        farmId=farm_id, displayName=ctx.unique_name("sim2real-afr-fleet-"), roleArn=role_arn,
        maxWorkerCount=1, tags=_LABEL,
        configuration={"customerManaged": {"mode": "NO_SCALING", "workerCapabilities": {
            "vCpuCount": {"min": 1, "max": 8}, "memoryMiB": {"min": 512, "max": 16384},
            "osFamily": "LINUX", "cpuArchitectureType": "x86_64"}}},
    ), while_codes=("ValidationException", "AccessDeniedException"))["fleetId"]

    def remove() -> None:
        _patient(lambda: dl.delete_fleet(farmId=farm_id, fleetId=fleet_id), while_codes=("ConflictException",))
        _until(lambda: _absent(lambda: dl.get_fleet(farmId=farm_id, fleetId=fleet_id)), bool,
               "fleet deletion", 240, 3)

    ctx.on_cleanup(_ignore_missing(remove))
    assert re.fullmatch(r"fleet-[0-9a-f]{32}", fleet_id), (
        f"CreateFleet returned a fleet id of length {len(fleet_id)} not shaped fleet-<32 hex>"
    )
    fleet = _until(lambda: dl.get_fleet(farmId=farm_id, fleetId=fleet_id),
                   lambda f: f["status"] != "CREATE_IN_PROGRESS", "fleet creation", 180)
    assert fleet["status"] == "ACTIVE", f"fleet status is {fleet['status']!r}, expected 'ACTIVE'"
    return fleet_id


def _make_worker(ctx, dl, farm_id: str, fleet_id: str) -> str:
    """A worker registered in the fleet and reported STARTED; cleanup stops then deletes it."""
    worker_id = dl.create_worker(farmId=farm_id, fleetId=fleet_id, tags=_LABEL)["workerId"]

    def remove() -> None:
        _patient(lambda: dl.update_worker(farmId=farm_id, fleetId=fleet_id, workerId=worker_id,
                                          status="STOPPED", capabilities=_HOST),
                 while_codes=("ConflictException",))
        _patient(lambda: dl.delete_worker(farmId=farm_id, fleetId=fleet_id, workerId=worker_id),
                 while_codes=("ConflictException",))

    ctx.on_cleanup(_ignore_missing(remove))
    assert re.fullmatch(r"worker-[0-9a-f]{32}", worker_id), (
        f"CreateWorker returned a worker id of length {len(worker_id)} not shaped worker-<32 hex>"
    )
    dl.update_worker(farmId=farm_id, fleetId=fleet_id, workerId=worker_id, status="STARTED",
                     capabilities=_HOST)
    return worker_id


def _signs_as_fleet_role(ctx, creds: dict, role_name: str, which: str) -> None:
    """Sign STS GetCallerIdentity with ``creds`` and assert it resolves to the fleet role here."""
    signer = ctx.client("sts", creds={"aws_access_key_id": creds["accessKeyId"],
                                      "aws_secret_access_key": creds["secretAccessKey"],
                                      "aws_session_token": creds["sessionToken"]})
    who = _patient(signer.get_caller_identity, while_codes=("InvalidClientTokenId",))
    kind, named = who["Arn"].split(":", 5)[5].split("/")[:2]
    assert (who["Account"] == ctx.account, kind, named == role_name) == (True, "assumed-role", True), (
        f"the {which} credentials must sign in this account as the fleet role; got own account "
        f"{who['Account'] == ctx.account!r}, identity type {kind!r}, fleet role named {named == role_name!r}"
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A started worker receives temporary credentials that sign as its fleet's role, while the
    same request for a worker id the fleet never registered is refused as not found.
    """
    dl = ctx.client("deadline")
    farm_id, farm_arn = _make_farm(ctx, dl)
    role_name, role_arn = _make_fleet_role(ctx, farm_arn)
    fleet_id = _make_fleet(ctx, dl, farm_id, role_arn)
    worker_id = _make_worker(ctx, dl, farm_id, fleet_id)

    issued = _patient(lambda: dl.assume_fleet_role_for_worker(farmId=farm_id, fleetId=fleet_id, workerId=worker_id),
                      while_codes=("ConflictException",))["credentials"]
    assert sorted(issued) == ["accessKeyId", "expiration", "secretAccessKey", "sessionToken"], (
        f"the fleet role credentials carry members {sorted(issued)!r}"
    )
    _signs_as_fleet_role(ctx, issued, role_name, "first")

    got = _refusal(lambda: dl.assume_fleet_role_for_worker(farmId=farm_id, fleetId=fleet_id, workerId=_PHANTOM))
    assert got == ("ResourceNotFoundException", f"Resource of type worker with id {_PHANTOM} does not exist."), (
        f"fleet role credentials for an unregistered worker answered {got!r}"
    )
    assert _absent(lambda: dl.get_worker(farmId=farm_id, fleetId=fleet_id, workerId=_PHANTOM)), (
        "GetWorker found the unregistered worker id after the refused credentials request"
    )

    renewed = _patient(lambda: dl.assume_fleet_role_for_worker(farmId=farm_id, fleetId=fleet_id, workerId=worker_id),
                       while_codes=("ConflictException",))["credentials"]
    assert sorted(renewed) == sorted(issued), (
        f"the renewed credentials carry members {sorted(renewed)!r}, the first issue {sorted(issued)!r}"
    )
    _signs_as_fleet_role(ctx, renewed, role_name, "renewed")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
