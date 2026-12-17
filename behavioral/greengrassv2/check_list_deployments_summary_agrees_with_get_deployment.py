"""list-deployments-summary-agrees-with-get-deployment."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-deployments-summary-agrees-with-get-deployment"
GROUP = "deployment-lifecycle"
SERVICES = ["greengrassv2"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

_SHARED = ("creationTimestamp", "deploymentId", "deploymentName", "deploymentStatus",
           "isLatestForTarget", "parentTargetArn", "revisionId", "targetArn")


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
    if gg.get_deployment(deploymentId=dep_id)["deploymentStatus"] == "ACTIVE":
        gg.cancel_deployment(deploymentId=dep_id)
        _settle(lambda: gg.get_deployment(deploymentId=dep_id)["deploymentStatus"],
                lambda s: s != "ACTIVE", "deployment no longer ACTIVE", 60)
    for attempt in range(6):
        try:
            gg.delete_deployment(deploymentId=dep_id)
            return
        except ClientError as exc:
            # The delete can be refused until the cancel has taken effect.
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 5:
                raise
        time.sleep(2 ** attempt)


def _summaries(gg, target_arn: str) -> dict:
    """ListDeployments (historyFilter ALL) for ``target_arn``, keyed by deploymentId."""
    pages = gg.get_paginator("list_deployments").paginate(targetArn=target_arn,
                                                         historyFilter="ALL")
    return {d["deploymentId"]: d for page in pages for d in page["deployments"]}


def _fields(record: dict) -> dict:
    return {k: record.get(k) for k in _SHARED}


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For a superseded and a current revision of one target, each ListDeployments summary carries
    the same name, status, revision, latest flag, target and creation time as GetDeployment.

    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_ListDeployments.html
    """
    gg = ctx.client("greengrassv2")
    iot = ctx.client("iot")
    group = ctx.unique_name("sim2real-ggv2-rel-tg-")

    target = iot.create_thing_group(thingGroupName=group,
                                    tags=[{"Key": "sim2real", "Value": group}])["thingGroupArn"]
    ctx.on_cleanup(_teardown(lambda g=group: iot.delete_thing_group(thingGroupName=g),
                             "ResourceNotFoundException"))

    names = {}
    for label in ("first", "second"):
        dep_id = gg.create_deployment(targetArn=target, deploymentName=f"{group}-{label}",
                                      tags={"sim2real": group})["deploymentId"]
        ctx.on_cleanup(_teardown(lambda d=dep_id: _retire(gg, d), "ResourceNotFoundException"))
        assert re.fullmatch(_UUID, dep_id), f"deploymentId {dep_id!r} is not a UUID"
        names[dep_id] = f"{group}-{label}"
    old_id, new_id = list(names)

    _settle(lambda: gg.get_deployment(deploymentId=old_id)["deploymentStatus"],
            lambda s: s == "INACTIVE", "first revision INACTIVE", 60)
    gets = {d: gg.get_deployment(deploymentId=d) for d in names}

    listed = _settle(
        lambda: _summaries(gg, target),
        lambda m: set(m) == set(names)
        and all(_fields(m[d]) == _fields(gets[d]) for d in names),
        "ListDeployments summaries matching GetDeployment", 90,
    )
    for dep_id in names:
        assert _fields(listed[dep_id]) == _fields(gets[dep_id]), (
            f"summary {_fields(listed[dep_id])!r} != GetDeployment {_fields(gets[dep_id])!r}"
        )

    shape = {d: (gets[d]["deploymentName"], gets[d]["revisionId"], gets[d]["deploymentStatus"],
                 gets[d]["isLatestForTarget"], gets[d]["targetArn"]) for d in names}
    want = {old_id: (names[old_id], "1", "INACTIVE", False, target),
            new_id: (names[new_id], "2", "ACTIVE", True, target)}
    assert shape == want, f"(name, revision, status, latest, target) per revision {shape!r}"
    assert "parentTargetArn" not in listed[old_id] and "parentTargetArn" not in listed[new_id], (
        "a deployment created without a parent lists a parentTargetArn"
    )
    assert gets[old_id]["creationTimestamp"] <= gets[new_id]["creationTimestamp"], (
        f"the superseding revision was created at {gets[new_id]['creationTimestamp']!r}, before "
        f"the first at {gets[old_id]['creationTimestamp']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
