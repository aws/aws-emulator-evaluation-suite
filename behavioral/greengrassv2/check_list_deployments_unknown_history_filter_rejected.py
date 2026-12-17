"""list-deployments-unknown-history-filter-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-deployments-unknown-history-filter-rejected"
GROUP = "deployment-listing"
SERVICES = ["greengrassv2"]

_DEPLOYMENT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _listed(gg, target_arn: str, history: str) -> list:
    out = []
    for page in gg.get_paginator("list_deployments").paginate(
        targetArn=target_arn, historyFilter=history
    ):
        out.extend(d["deploymentId"] for d in page["deployments"])
    return out


def _retire(gg, deployment_id: str) -> None:
    """Cancel an ACTIVE deployment and wait it out, then delete it."""
    try:
        if gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"] == "ACTIVE":
            gg.cancel_deployment(deploymentId=deployment_id)
            deadline = time.monotonic() + 60
            while gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"] == "ACTIVE":
                if time.monotonic() > deadline:
                    raise AssertionError("deployment still ACTIVE 60s after its cancel")
                time.sleep(2)
        gg.delete_deployment(deploymentId=deployment_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_thing(iot, name: str) -> None:
    try:
        iot.delete_thing(thingName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListDeployments accepts only ALL or LATEST_ONLY as historyFilter: an unlisted value is
    refused with ValidationException, while on the same target ALL lists both of its revisions
    and LATEST_ONLY lists only the newer one.
    """
    gg = ctx.client("greengrassv2")
    iot = ctx.client("iot")

    thing = ctx.unique_name("sim2real-ggv2-hist-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(lambda: _drop_thing(iot, thing))
    assert re.fullmatch(
        rf"arn:[^:]+:iot:{re.escape(ctx.region)}:{ctx.account}:thing/{re.escape(thing)}", thing_arn
    ), f"CreateThing returned an ARN of unexpected form: {thing_arn!r}"

    ids = []
    for suffix in ("r1", "r2"):
        dep = gg.create_deployment(targetArn=thing_arn, deploymentName=f"{thing}-{suffix}",
                                   tags={"sim2real": "history-filter"})
        ctx.on_cleanup(lambda d=dep["deploymentId"]: _retire(gg, d))
        assert _DEPLOYMENT_ID.fullmatch(dep["deploymentId"]), (
            f"CreateDeployment {suffix} returned a deploymentId that is not a lowercase UUID "
            f"({len(dep['deploymentId'])} chars)"
        )
        ids.append(dep["deploymentId"])
    assert ids[0] != ids[1], "the two CreateDeployment calls returned the same deploymentId"

    deadline = time.monotonic() + 60
    while set(ids) - set(every := _listed(gg, thing_arn, "ALL")):
        if time.monotonic() > deadline:
            raise AssertionError(f"historyFilter=ALL never listed both revisions; saw {every!r}")
        time.sleep(2)
    assert sorted(every) == sorted(ids), (
        f"historyFilter=ALL listed {len(every)} id(s) for the thing, expected exactly its 2"
    )

    deadline = time.monotonic() + 60
    while (latest := _listed(gg, thing_arn, "LATEST_ONLY")) != [ids[1]]:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"historyFilter=LATEST_ONLY never listed only the newer revision; it listed "
                f"{len(latest)} id(s), the newer one {'among them' if ids[1] in latest else 'absent'}"
            )
        time.sleep(2)

    got = _refusal(lambda: gg.list_deployments(targetArn=thing_arn, historyFilter="EVERY_REVISION"))
    assert got == ("ValidationException", (
        "1 validation error detected: Value 'EVERY_REVISION' at 'historyFilter' failed to "
        "satisfy constraint: Member must satisfy enum value set: [ALL, LATEST_ONLY]"
    )), f"historyFilter=EVERY_REVISION answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
