"""list-fleets-pages-concatenate-to-the-unpaged-list-of-the-farm."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-fleets-pages-concatenate-to-the-unpaged-list-of-the-farm"
GROUP = "pagination"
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
    name = ctx.unique_name("sim2real-flpage-")[:64]
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    expected = f"arn:{re.escape(partition)}:iam::{ctx.account}:role/{re.escape(name)}"
    assert isinstance(arn, str) and re.fullmatch(expected, arn), (
        "CreateRole answered an ARN that is not this account's role of the name it was given"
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


def _page_through(dl, farm_id: str, size: int) -> list[list[str]]:
    """Every ListFleets page of the farm at ``size`` items a page, following nextToken by hand."""
    pages: list[list[str]] = []
    token = None
    for _ in range(20):
        kwargs = {"farmId": farm_id, "maxResults": size}
        if token:
            kwargs["nextToken"] = token
        answer = dl.list_fleets(**kwargs)
        pages.append([f["fleetId"] for f in answer["fleets"]])
        token = answer.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"ListFleets at {size} a page still had a nextToken after 20 pages")


def _unpaged(dl, farm_id: str, want: set[str], budget_s: float) -> list[str]:
    """One ListFleets call at the largest page size, polled until it holds every id in ``want``."""
    end = time.monotonic() + budget_s
    while True:
        answer = dl.list_fleets(farmId=farm_id, maxResults=100)
        ids = [f["fleetId"] for f in answer["fleets"]]
        if want <= set(ids) or time.monotonic() > end:
            assert "nextToken" not in answer, "ListFleets of three fleets at 100 a page paged on"
            return ids
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    count = len(result.get("fleets", []))
    raise AssertionError(f"expected a refusal, the call succeeded with {count} fleet(s)")


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """ListFleets paged one or two at a time yields the unpaged list of the farm's fleets, each
    exactly once, with no token on the last page; a nextToken it never issued is refused.
    """
    dl = ctx.client("deadline")
    iam = ctx.client("iam")

    farm_id = dl.create_farm(
        displayName=ctx.unique_name("sim2real-flpage-"), tags={"sim2real": CHECK}
    )["farmId"]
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

    created: list[str] = []
    for n in range(3):
        fleet_id = _create_fleet(dl, farm_id, role_arn, ctx.unique_name(f"sim2real-flpage-{n}-"))
        ctx.on_cleanup(lambda f=fleet_id: _drop_fleet(dl, farm_id, f))
        assert _FLEET_ID.match(fleet_id), f"fleetId {fleet_id!r} is not fleet-<32 hex>"
        created.append(fleet_id)
    for fleet_id in created:
        status = _fleet_status(dl, farm_id, fleet_id, 120.0)
        assert status == "ACTIVE", f"a new customer-managed fleet settled at {status!r}"

    whole = _unpaged(dl, farm_id, set(created), 60.0)
    assert sorted(whole) == sorted(created), (
        f"the unpaged list holds {len(whole)} fleet(s), "
        f"{len(set(whole) & set(created))} of the 3 created"
    )

    for size in (1, 2):
        pages = _page_through(dl, farm_id, size)
        joined = [fid for page in pages for fid in page]
        assert all(len(page) <= size for page in pages), (
            f"at {size} a page ListFleets answered pages of {[len(p) for p in pages]!r}"
        )
        assert len(joined) == len(set(joined)), (
            f"at {size} a page a fleet came back twice: page sizes {[len(p) for p in pages]!r}"
        )
        assert sorted(joined) == sorted(whole), (
            f"at {size} a page the pages hold {len(joined)} fleet(s), "
            f"{len(set(joined) & set(whole))} of the {len(whole)} the unpaged list holds"
        )
        assert pages[-1], f"at {size} a page the last page was empty: {[len(p) for p in pages]!r}"

    forged = "sim2real" + uuid.uuid4().hex
    code, message = _refusal(lambda: dl.list_fleets(farmId=farm_id, nextToken=forged))
    assert (code, message) == ("ValidationException", "The provided next token is not valid."), (
        f"ListFleets with a nextToken it never issued answered {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
