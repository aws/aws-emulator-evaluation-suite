"""delete-fleet-retried-with-its-client-token-answers-as-the-first-delete."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-fleet-retried-with-its-client-token-answers-as-the-first-delete"
GROUP = "idempotency"
SERVICES = ["deadline"]

_FLEET_ID = re.compile(r"^fleet-[0-9a-f]{32}$")
_FARM_ID = re.compile(r"farm-[0-9a-f]{32}")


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


def _farm_log_sweep(ctx, farm_id: str):
    """A cleanup removing the log groups Deadline Cloud opens under the farm, which outlive it."""
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm_id}/"

    def sweep() -> None:
        clear = 0
        for _ in range(15):
            found = [
                g["logGroupName"]
                for page in logs.get_paginator("describe_log_groups").paginate(
                    logGroupNamePrefix=prefix
                )
                for g in page["logGroups"]
            ]
            for group in found:
                _teardown(
                    lambda g=group: logs.delete_log_group(logGroupName=g),
                    "ResourceNotFoundException",
                )()
            clear = 0 if found else clear + 1
            if clear == 3:
                return
            time.sleep(2)
        raise AssertionError("log groups under the farm's prefix were still reappearing")

    return sweep


def _worker_role(ctx, iam, partition: str, farm_arn: str) -> str:
    """A role only the Deadline Cloud credentials service may assume, for this farm alone."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "credentials.deadline.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": ctx.account},
                    "ArnEquals": {"aws:SourceArn": farm_arn},
                },
            }
        ],
    }
    name = ctx.unique_name("sim2real-fldel-")[:64]
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    want_arn = f"arn:{re.escape(partition)}:iam::{ctx.account}:role/{re.escape(name)}"
    assert isinstance(arn, str) and re.fullmatch(want_arn, arn), (
        "CreateRole answered an ARN that is not this account's role under the name sent"
    )
    # CreateFleet refuses a role that cannot run the worker calls on its farm.
    worker_calls = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "deadline:AssumeFleetRoleForWorker",
                    "deadline:UpdateWorker",
                    "deadline:DeleteWorker",
                    "deadline:UpdateWorkerSchedule",
                    "deadline:BatchGetJobEntity",
                    "deadline:AssumeQueueRoleForWorker",
                ],
                "Resource": [farm_arn, f"{farm_arn}/*"],
            }
        ],
    }
    iam.put_role_policy(
        RoleName=name, PolicyName="worker-calls", PolicyDocument=json.dumps(worker_calls)
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="worker-calls"),
            "NoSuchEntity",
        )
    )
    return arn


def _create_fleet(dl, farm_id: str, role_arn: str, name: str) -> str:
    """CreateFleet, retried while a role created moments ago is not yet usable."""
    config = {
        "customerManaged": {
            "mode": "NO_SCALING",
            "workerCapabilities": {
                "vCpuCount": {"min": 2},
                "memoryMiB": {"min": 2048},
                "osFamily": "LINUX",
                "cpuArchitectureType": "x86_64",
            },
        }
    }
    for attempt in range(8):
        try:
            return dl.create_fleet(
                farmId=farm_id,
                displayName=name,
                roleArn=role_arn,
                maxWorkerCount=1,
                configuration=config,
                tags={"sim2real": CHECK},
            )["fleetId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _fleet_status(dl, farm_id: str, fleet_id: str, budget_s: float) -> str:
    """GetFleet's status once it is no longer CREATE_IN_PROGRESS."""
    end = time.monotonic() + budget_s
    while True:
        status = dl.get_fleet(farmId=farm_id, fleetId=fleet_id)["status"]
        if status != "CREATE_IN_PROGRESS" or time.monotonic() > end:
            return status
        time.sleep(2)


def _fleet_gone(dl, farm_id: str, fleet_id: str, budget_s: float) -> tuple[str, str]:
    """GetFleet polled until it is refused; the refusal it ends on."""
    end = time.monotonic() + budget_s
    while True:
        try:
            status = dl.get_fleet(farmId=farm_id, fleetId=fleet_id)["status"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > end:
            raise AssertionError(f"the deleted fleet still reads as {status!r}")
        time.sleep(2)


def _drop_fleet(dl, farm_id: str, fleet_id: str) -> None:
    """Delete a fleet and wait until GetFleet no longer finds it, so its role outlives it."""
    dl.delete_fleet(farmId=farm_id, fleetId=fleet_id)
    got = _fleet_gone(dl, farm_id, fleet_id, 120.0)
    want = (
        "ResourceNotFoundException",
        f"Resource of type fleet with id {fleet_id} does not exist.",
    )
    if got != want:
        raise AssertionError(f"GetFleet on a deleted fleet answered {got!r}")


def _answer(response: dict) -> tuple[int, dict]:
    """A response's HTTP status and its body without the request metadata."""
    body = {k: v for k, v in response.items() if k != "ResponseMetadata"}
    return response["ResponseMetadata"]["HTTPStatusCode"], body


def _fleet_ids(dl, farm_id: str) -> set[str]:
    ids: set[str] = set()
    for page in dl.get_paginator("list_fleets").paginate(farmId=farm_id):
        ids.update(f["fleetId"] for f in page["fleets"])
    return ids


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """DeleteFleet sent again with its client token succeeds like the first and removes nothing
    more: GetFleet then answers ResourceNotFoundException while the farm's other fleet stays ACTIVE.
    """
    dl = ctx.client("deadline")
    iam = ctx.client("iam")

    farm = dl.create_farm(displayName=ctx.unique_name("sim2real-fldel-"), tags={"sim2real": CHECK})
    farm_id = farm["farmId"]
    ctx.on_cleanup(
        _teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException")
    )
    ctx.on_cleanup(_farm_log_sweep(ctx, farm_id))
    assert isinstance(farm_id, str) and _FARM_ID.fullmatch(farm_id), (
        f"farmId {farm_id!r} is not farm-<32 hex>"
    )
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    farm_arn = f"arn:{partition}:deadline:{ctx.region}:{ctx.account}:farm/{farm_id}"
    role_arn = _worker_role(ctx, iam, partition, farm_arn)

    doomed = _create_fleet(dl, farm_id, role_arn, ctx.unique_name("sim2real-fldel-a-"))
    ctx.on_cleanup(lambda f=doomed: _drop_fleet(dl, farm_id, f))
    kept = _create_fleet(dl, farm_id, role_arn, ctx.unique_name("sim2real-fldel-b-"))
    ctx.on_cleanup(lambda f=kept: _drop_fleet(dl, farm_id, f))
    for fleet_id in (doomed, kept):
        assert _FLEET_ID.match(fleet_id), f"fleetId {fleet_id!r} is not fleet-<32 hex>"
        status = _fleet_status(dl, farm_id, fleet_id, 120.0)
        assert status == "ACTIVE", f"a new customer-managed fleet settled at {status!r}"

    token = str(uuid.uuid4())
    first = _answer(dl.delete_fleet(farmId=farm_id, fleetId=doomed, clientToken=token))
    assert first == (200, {}), f"DeleteFleet answered HTTP {first[0]!r} with body {first[1]!r}"
    retried = _answer(dl.delete_fleet(farmId=farm_id, fleetId=doomed, clientToken=token))
    assert retried == first, (
        f"DeleteFleet retried with its token answered HTTP {retried[0]!r} with body "
        f"{retried[1]!r}, not the first delete's HTTP {first[0]!r} with {first[1]!r}"
    )

    code, message = _fleet_gone(dl, farm_id, doomed, 120.0)
    assert (code, message) == (
        "ResourceNotFoundException",
        f"Resource of type fleet with id {doomed} does not exist.",
    ), f"GetFleet on the deleted fleet answered {code!r}: {message!r}"
    listed = _fleet_ids(dl, farm_id)
    assert doomed not in listed, "ListFleets still lists the deleted fleet"
    assert kept in listed, "the fleet that was never deleted is no longer listed"
    assert dl.get_fleet(farmId=farm_id, fleetId=kept)["status"] == "ACTIVE", (
        "the fleet that was never deleted left ACTIVE"
    )

    later = _answer(
        dl.delete_fleet(farmId=farm_id, fleetId=doomed, clientToken=str(uuid.uuid4()))
    )
    assert later == first, (
        f"DeleteFleet of the deleted fleet under a new token answered HTTP {later[0]!r} "
        f"with body {later[1]!r}"
    )
    got = _fleet_gone(dl, farm_id, doomed, 30.0)
    assert got == (
        "ResourceNotFoundException",
        f"Resource of type fleet with id {doomed} does not exist.",
    ), f"the deleted fleet now answers {got!r}"
    assert dl.get_fleet(farmId=farm_id, fleetId=kept)["status"] == "ACTIVE", (
        "a repeated delete of one fleet moved the other fleet off ACTIVE"
    )

    never = "fleet-" + uuid.uuid4().hex
    blind = _answer(dl.delete_fleet(farmId=farm_id, fleetId=never))
    assert blind == first, (
        f"DeleteFleet of a fleet id never created answered HTTP {blind[0]!r} "
        f"with body {blind[1]!r}"
    )
    listed = _fleet_ids(dl, farm_id)
    assert listed == {kept}, (
        f"after every delete the farm lists {len(listed)} fleet(s), the kept one present: "
        f"{kept in listed}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
