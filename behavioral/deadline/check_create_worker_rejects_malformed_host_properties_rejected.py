"""create-worker-rejects-malformed-host-properties-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-worker-rejects-malformed-host-properties-rejected"
GROUP = "worker-validation"
SERVICES = ["deadline"]

_LABEL = {"sim2real": CHECK}
_MANAGED_FLEET_POLICY = "AWSDeadlineCloud-FleetWorker"
_HOST = {
    "amounts": [{"name": "amount.worker.vcpu", "value": 2.0},
                {"name": "amount.worker.memory", "value": 2048.0}],
    "attributes": [{"name": "attr.worker.os.family", "values": ["linux"]},
                   {"name": "attr.worker.cpu.arch", "values": ["x86_64"]}],
}


def _managed_fleet_policy_document(ctx) -> str:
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


def _ignoring(undo, *absent: str):
    """A cleanup that treats only the resource's own not-found codes as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _backoff(call, *transient: str, tries: int = 10):
    """``call()``, repeated with growing pauses while it answers one of ``transient``."""
    pause = 1.0
    for attempt in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in transient or attempt == tries - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _refused(fn) -> dict:
    """The whole error body ``fn`` is refused with; a success raises naming what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        body = {k: v for k, v in exc.response.items() if k not in ("ResponseMetadata", "Error")}
        return {"code": exc.response["Error"]["Code"], "message": exc.response["Error"]["Message"], **body}
    raise AssertionError(f"expected a refusal, the call succeeded with {answer!r}")


def _await(ctx, read, ok, what: str, cap_s: float = 180.0):
    """Read until ``ok`` holds, pausing at most 2 s, within the check's remaining time."""
    stop = time.monotonic() + min(cap_s, max(ctx.time_left() - 30.0, 5.0))
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not happen; last read {seen!r}")
        time.sleep(2.0)


def _missing(read) -> bool:
    """True once ``read()`` answers ResourceNotFoundException."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _status(dl, farm: str, fleet: str, worker: str) -> str:
    return dl.get_worker(farmId=farm, fleetId=fleet, workerId=worker)["status"]


def _farm(ctx, dl) -> tuple[str, str]:
    """A farm, the log groups Deadline Cloud makes in it reaped, and a fleet role only it may assume."""
    farm = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_LABEL)["farmId"]
    ctx.on_cleanup(_ignoring(lambda: _backoff(lambda: dl.delete_farm(farmId=farm), "ConflictException"),
                             "ResourceNotFoundException"))
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm}/"

    def drop_log_groups() -> None:
        quiet = 0
        for _ in range(15):
            found = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
                logGroupNamePrefix=prefix) for g in page["logGroups"]]
            quiet = quiet + 1 if not found else 0
            if quiet == 2:
                return
            for name in found:
                _ignoring(lambda n=name: logs.delete_log_group(logGroupName=n), "ResourceNotFoundException")()
            time.sleep(2.0)
        raise AssertionError(f"log groups under {prefix} kept coming back")

    ctx.on_cleanup(drop_log_groups)

    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dlrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "credentials.deadline.amazonaws.com"},
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                      "ArnEquals": {"aws:SourceArn": f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm}"}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignoring(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_MANAGED_FLEET_POLICY,
                        PolicyDocument=_managed_fleet_policy_document(ctx))
    ctx.on_cleanup(_ignoring(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_MANAGED_FLEET_POLICY),
                             "NoSuchEntity"))
    return farm, role_arn


def _fleet(ctx, dl, farm: str, role_arn: str) -> str:
    """An ACTIVE customer-managed fleet of the farm, deleted and awaited gone at cleanup."""
    # Deadline Cloud answers ValidationException until IAM has propagated the new role to it.
    fleet = _backoff(lambda: dl.create_fleet(
        farmId=farm, displayName=ctx.unique_name("sim2real-fleet-"), roleArn=role_arn, maxWorkerCount=2,
        configuration={"customerManaged": {"mode": "NO_SCALING", "workerCapabilities": {
            "vCpuCount": {"min": 1, "max": 4}, "memoryMiB": {"min": 1024, "max": 8192},
            "osFamily": "LINUX", "cpuArchitectureType": "x86_64"}}},
        tags=_LABEL), "ValidationException", "AccessDeniedException")["fleetId"]

    def drop_fleet() -> None:
        _backoff(lambda: dl.delete_fleet(farmId=farm, fleetId=fleet), "ConflictException")
        _await(ctx, lambda: _missing(lambda: dl.get_fleet(farmId=farm, fleetId=fleet)), bool, "the fleet's deletion")

    ctx.on_cleanup(_ignoring(drop_fleet, "ResourceNotFoundException"))
    state = _await(ctx, lambda: dl.get_fleet(farmId=farm, fleetId=fleet)["status"],
                   lambda s: s != "CREATE_IN_PROGRESS", "the fleet's creation")
    assert state == "ACTIVE", f"the new fleet settled in {state!r}, expected ACTIVE"
    return fleet


def _worker(ctx, dl, farm: str, fleet: str, **create) -> str:
    """A CREATED worker of the fleet, stopped and deleted at cleanup."""
    worker = dl.create_worker(farmId=farm, fleetId=fleet, tags=_LABEL, **create)["workerId"]

    def drop_worker() -> None:
        if _status(dl, farm, fleet, worker) not in ("CREATED", "STOPPED"):
            dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STOPPED", capabilities=_HOST)
        _backoff(lambda: dl.delete_worker(farmId=farm, fleetId=fleet, workerId=worker), "ConflictException")

    ctx.on_cleanup(_ignoring(drop_worker, "ResourceNotFoundException"))
    return worker


def _workers(dl, farm: str, fleet: str) -> set:
    out, token = set(), None
    while True:
        page = dl.list_workers(farmId=farm, fleetId=fleet, **({"nextToken": token} if token else {}))
        out |= {w["workerId"] for w in page["workers"]}
        token = page.get("nextToken")
        if not token:
            return out


_BAD_IPV4 = "192.0.2.256"
_BAD_HOST = "render node 01"
_HOST_PATTERN = "^[a-zA-Z0-9_\\.\\-]{0,255}$"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateWorker refuses an IPv4 address outside dotted-quad range and a host name with spaces
    with ValidationException, registering nothing; well-formed host properties register and read back."""
    dl = ctx.client("deadline")
    farm, role_arn = _farm(ctx, dl)
    fleet = _fleet(ctx, dl, farm, role_arn)

    def attempt(props: dict) -> dict:
        def create():
            made = dl.create_worker(farmId=farm, fleetId=fleet, hostProperties=props, tags=_LABEL)
            ctx.on_cleanup(_ignoring(lambda w=made["workerId"]: dl.delete_worker(
                farmId=farm, fleetId=fleet, workerId=w), "ResourceNotFoundException"))
            return made

        return _refused(create)

    bad_ip = attempt({"hostName": "render-node-01", "ipAddresses": {"ipV4Addresses": [_BAD_IPV4]}})
    assert (bad_ip["code"], bad_ip["message"]) == (
        "ValidationException",
        f"The IP address: {_BAD_IPV4} does not appear to be formatted correctly. "
        "Please use standard format for IPv4.",
    ), f"an out-of-range IPv4 address got {bad_ip!r}"
    assert bad_ip.get("reason") == "FIELD_VALIDATION_FAILED", f"the refusal's reason is {bad_ip!r}"

    bad_name = attempt({"hostName": _BAD_HOST, "ipAddresses": {"ipV4Addresses": ["192.0.2.10"]}})
    assert (bad_name["code"], bad_name["message"]) == (
        "ValidationException",
        f'[ECMA 262 regex "{_HOST_PATTERN}" does not match input string "{_BAD_HOST}"]',
    ), f"a host name with spaces got {bad_name!r}"
    assert _workers(dl, farm, fleet) == set(), "a refused CreateWorker still registered a worker"

    good = {"hostName": "render-node-01", "ipAddresses": {"ipV4Addresses": ["192.0.2.10"]}}
    worker = _worker(ctx, dl, farm, fleet, hostProperties=good)
    read = dl.get_worker(farmId=farm, fleetId=fleet, workerId=worker)
    assert (read["status"], read["hostProperties"]) == ("CREATED", good), (
        f"the registered worker reads back as {read['status']!r} with {read['hostProperties']!r}"
    )
    assert _workers(dl, farm, fleet) == {worker}, "the fleet does not list exactly the one registered worker"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
