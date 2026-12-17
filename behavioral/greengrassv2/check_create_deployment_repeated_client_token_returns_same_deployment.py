"""create-deployment-repeated-client-token-returns-same-deployment."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-deployment-repeated-client-token-returns-same-deployment"
GROUP = "idempotency"
SERVICES = ["greengrassv2"]

_JOB_ARN = r"arn:[^:]*:iot:[^:]+:[0-9]+:job/.+"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(read, ok, label: str, cap_s: float):
    """Poll ``read()`` every 2 s until ``ok(value)``; raise naming the last value."""
    end = time.monotonic() + cap_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"{label} not reached in {cap_s:.0f}s; last {value!r}")
        time.sleep(2)


def _retire(gg, dep_id: str) -> None:
    """Cancel the deployment while it is ACTIVE, then delete it; only its not-found ends early."""
    status = gg.get_deployment(deploymentId=dep_id)["deploymentStatus"]
    if status == "ACTIVE":
        gg.cancel_deployment(deploymentId=dep_id)
        _settle(lambda: gg.get_deployment(deploymentId=dep_id)["deploymentStatus"],
                lambda s: s != "ACTIVE", "deployment no longer ACTIVE", 60)
    for attempt in range(6):
        try:
            gg.delete_deployment(deploymentId=dep_id)
            return
        except ClientError as exc:
            # A delete right after the cancel can still be refused until the cancel lands.
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 5:
                raise
        time.sleep(2 ** attempt)


def _history(gg, target_arn: str) -> dict:
    """Every deployment of ``target_arn`` (historyFilter ALL), by id, across all pages."""
    pages = gg.get_paginator("list_deployments").paginate(targetArn=target_arn,
                                                         historyFilter="ALL")
    return {d["deploymentId"]: d for page in pages for d in page["deployments"]}


def _body(resp: dict) -> dict:
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateDeployment resent with the same clientToken returns the first deployment and adds no
    revision for the target, while a new token creates a second revision that supersedes it.

    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_CreateDeployment.html
    """
    gg = ctx.client("greengrassv2")
    iot = ctx.client("iot")
    group = ctx.unique_name("sim2real-ggv2-idem-tg-")
    token = ctx.unique_name("sim2real-tok-")
    labels = {"sim2real": group}

    target = iot.create_thing_group(thingGroupName=group,
                                    tags=[{"Key": "sim2real", "Value": group}])["thingGroupArn"]
    ctx.on_cleanup(_teardown(lambda g=group: iot.delete_thing_group(thingGroupName=g),
                             "ResourceNotFoundException"))

    first = gg.create_deployment(targetArn=target, deploymentName=group, clientToken=token,
                                 tags=labels)
    dep_id = first["deploymentId"]
    ctx.on_cleanup(_teardown(lambda d=dep_id: _retire(gg, d), "ResourceNotFoundException"))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", dep_id), (
        f"deploymentId {dep_id!r} is not a UUID"
    )
    assert re.fullmatch(_JOB_ARN, first["iotJobArn"]), f"iotJobArn {first['iotJobArn']!r}"
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", first["iotJobId"]), (
        f"iotJobId {first['iotJobId']!r} is not an IoT job id"
    )
    assert first["iotJobArn"].endswith(f":job/{first['iotJobId']}"), (
        "iotJobArn does not end with the returned iotJobId"
    )

    replay = gg.create_deployment(targetArn=target, deploymentName=group, clientToken=token,
                                  tags=labels)
    assert _body(replay) == _body(first), (
        f"the same clientToken returned {_body(replay)!r}, the first call returned {_body(first)!r}"
    )

    listed = _settle(lambda: _history(gg, target), lambda h: dep_id in h,
                     "first deployment listed", 60)
    assert set(listed) == {dep_id}, (
        f"after the replay the target's history holds {len(listed)} deployment(s), expected one"
    )
    got = gg.get_deployment(deploymentId=dep_id)
    seen = (got["revisionId"], got["deploymentStatus"], got["isLatestForTarget"])
    assert seen == ("1", "ACTIVE", True), (
        f"the replayed deployment reads (revisionId, status, latest) {seen!r}, expected "
        f"('1', 'ACTIVE', True)"
    )

    fresh = gg.create_deployment(targetArn=target, deploymentName=group,
                                 clientToken=ctx.unique_name("sim2real-tok-"), tags=labels)
    fresh_id = fresh["deploymentId"]
    ctx.on_cleanup(_teardown(lambda d=fresh_id: _retire(gg, d), "ResourceNotFoundException"))
    assert fresh_id != dep_id, "a new clientToken returned the first deployment's id"
    assert fresh["iotJobId"] != first["iotJobId"], "a new clientToken reused the first IoT job"

    both = _settle(lambda: _history(gg, target), lambda h: set(h) == {dep_id, fresh_id},
                   "both revisions listed", 60)
    assert set(both) == {dep_id, fresh_id}, f"history holds {len(both)} deployment(s)"
    old = _settle(lambda: gg.get_deployment(deploymentId=dep_id),
                  lambda d: d["deploymentStatus"] != "ACTIVE", "first revision superseded", 60)
    new = gg.get_deployment(deploymentId=fresh_id)
    pair = ((old["revisionId"], old["deploymentStatus"], old["isLatestForTarget"]),
            (new["revisionId"], new["deploymentStatus"], new["isLatestForTarget"]))
    assert pair == (("1", "INACTIVE", False), ("2", "ACTIVE", True)), (
        f"(revisionId, status, latest) of the first and second revisions are {pair!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
