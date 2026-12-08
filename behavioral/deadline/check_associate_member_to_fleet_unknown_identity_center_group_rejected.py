"""associate-member-to-fleet-unknown-identity-center-group-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-member-to-fleet-unknown-identity-center-group-rejected"
GROUP = "membership"
SERVICES = ["deadline"]

# Well-formed IAM Identity Center ids that name no identity store or group.
_STORE = "d-0000000000"
_GROUP_ID = "00000000-0000-4000-8000-0000000000c3"
_NO_FLEET = "fleet-" + "0" * 32
_LABEL = {"sim2real": "associate-member-to-fleet"}
_WORKER_ACTIONS = [
    "deadline:AssumeFleetRoleForWorker",
    "deadline:UpdateWorker",
    "deadline:UpdateWorkerSchedule",
    "deadline:BatchGetJobEntity",
    "deadline:AssumeQueueRoleForWorker",
]


def _refusal(fn) -> tuple[int, str, str]:
    """Status, code and message of the refusal ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _undo(fn, *gone: str):
    def runner() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return runner


def _service_log_sweep(ctx, farm_id: str):
    """Deletes the log groups the service opens under the farm, until three reads in a row find none."""
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm_id}/"

    def sweep() -> None:
        quiet = 0
        for _ in range(20):
            pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix)
            names = [g["logGroupName"] for page in pages for g in page["logGroups"]]
            for group in names:
                _undo(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")()
            quiet = 0 if names else quiet + 1
            if quiet == 3:
                return
            time.sleep(2)
        raise AssertionError(f"log groups under the farm prefix kept reappearing: {len(names)} still listed")

    return sweep


def _worker_role(ctx, iam, farm_id: str) -> str:
    """A fleet role only the Deadline credentials service may assume, for this farm alone."""
    me = ctx.client("sts").get_caller_identity()
    partition = me["Arn"].split(":")[1]
    farm_arn = f"arn:{partition}:deadline:{ctx.region}:{me['Account']}:farm/{farm_id}"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": "sts:AssumeRole",
        "Principal": {"Service": "credentials.deadline.amazonaws.com"},
        "Condition": {"StringEquals": {"aws:SourceAccount": me["Account"]},
                      "ArnEquals": {"aws:SourceArn": farm_arn}},
    }]}
    name = ctx.unique_name("sim2real-fleet-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:role/sim2real-fleet-role-[0-9a-z-]+", arn), (
        f"CreateRole returned a malformed ARN shape: {len(arn)} characters"
    )
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": _WORKER_ACTIONS, "Resource": "*",
        "Condition": {"StringEquals": {"aws:PrincipalAccount": "${aws:ResourceAccount}"}},
    }]}
    iam.put_role_policy(RoleName=name, PolicyName="fleet-worker", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_undo(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="fleet-worker"), "NoSuchEntity"
    ))
    return arn


def _create_fleet(ctx, dl, farm_id: str, role_arn: str) -> str:
    """A customer-managed fleet capped at zero workers; retried while the new role propagates."""
    for attempt in range(10):
        try:
            return dl.create_fleet(
                farmId=farm_id, displayName=ctx.unique_name("sim2real-fleet-"), roleArn=role_arn,
                maxWorkerCount=0, tags=_LABEL,
                configuration={"customerManaged": {"mode": "NO_SCALING", "workerCapabilities": {
                    "vCpuCount": {"min": 1}, "memoryMiB": {"min": 1024},
                    "osFamily": "LINUX", "cpuArchitectureType": "x86_64",
                }}},
            )["fleetId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "sts:AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("unreachable")


def _until(ctx, read, done, what: str, cap_s: float = 240.0):
    limit = time.monotonic() + max(30.0, min(cap_s, ctx.time_left() - 90.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > limit:
            raise AssertionError(f"{what}: last read {value!r}")
        time.sleep(2)


def _fleet_gone(dl, farm_id: str, fleet_id: str) -> bool:
    try:
        dl.get_fleet(farmId=farm_id, fleetId=fleet_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_fleet(ctx, dl, farm_id: str, fleet_id: str) -> None:
    dl.delete_fleet(farmId=farm_id, fleetId=fleet_id)
    _until(ctx, lambda: _fleet_gone(dl, farm_id, fleet_id), bool, "the fleet was still present after delete")


def _member_ids(dl, farm_id: str, fleet_id: str) -> list[str]:
    ids: list[str] = []
    for page in dl.get_paginator("list_fleet_members").paginate(farmId=farm_id, fleetId=fleet_id):
        ids.extend(m["principalId"] for m in page["members"])
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Assigning a fleet membership to an Identity Center group that does not exist is refused as not
    found, naming the principal rather than the fleet, and the fleet's member list stays without it.
    """
    dl = ctx.client("deadline")
    iam = ctx.client("iam")
    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_LABEL)["farmId"]
    ctx.on_cleanup(_undo(lambda f=farm_id: dl.delete_farm(farmId=f), "ResourceNotFoundException"))
    # The service opens a log group per queue and fleet; it outlives them, so it is swept after both.
    ctx.on_cleanup(_service_log_sweep(ctx, farm_id))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm_id), f"CreateFarm returned a malformed id: {farm_id!r}"

    role_arn = _worker_role(ctx, iam, farm_id)
    fleet_id = _create_fleet(ctx, dl, farm_id, role_arn)
    ctx.on_cleanup(_undo(
        lambda f=farm_id, fl=fleet_id: _delete_fleet(ctx, dl, f, fl), "ResourceNotFoundException"
    ))
    assert re.fullmatch(r"fleet-[0-9a-f]{32}", fleet_id), f"CreateFleet returned a malformed id: {fleet_id!r}"

    fleet = _until(
        ctx, lambda: dl.get_fleet(farmId=farm_id, fleetId=fleet_id),
        lambda f: f["status"] != "CREATE_IN_PROGRESS", "the fleet never left CREATE_IN_PROGRESS",
    )
    assert fleet["status"] == "ACTIVE", f"the fleet settled at {fleet['status']!r}, expected ACTIVE"
    assert fleet["maxWorkerCount"] == 0, f"fleet maxWorkerCount is {fleet['maxWorkerCount']!r}, expected 0"
    assert _GROUP_ID not in _member_ids(dl, farm_id, fleet_id), "a new fleet already lists the group"

    got = _refusal(lambda: dl.associate_member_to_fleet(
        farmId=farm_id, fleetId=fleet_id, principalId=_GROUP_ID, principalType="GROUP",
        identityStoreId=_STORE, membershipLevel="MANAGER",
    ))
    assert got == (404, "ResourceNotFoundException", "Principal ID or Identity Store ID not found."), (
        f"associating an unknown group with the fleet answered {got!r}"
    )

    assert _GROUP_ID not in _member_ids(dl, farm_id, fleet_id), (
        "the refused group appears among the fleet members"
    )

    # The same call against a fleet id the farm never had is refused for the fleet instead.
    missing = _refusal(lambda: dl.associate_member_to_fleet(
        farmId=farm_id, fleetId=_NO_FLEET, principalId=_GROUP_ID, principalType="GROUP",
        identityStoreId=_STORE, membershipLevel="MANAGER",
    ))
    assert missing == (
        404, "ResourceNotFoundException", f"Resource of type fleet with id {_NO_FLEET} does not exist.",
    ), f"associating with a fleet that does not exist answered {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
