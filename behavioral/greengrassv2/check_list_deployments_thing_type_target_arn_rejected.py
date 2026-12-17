"""list-deployments-thing-type-target-arn-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-deployments-thing-type-target-arn-rejected"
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


def _ids_for(gg, target_arn: str) -> set:
    ids = set()
    for page in gg.get_paginator("list_deployments").paginate(targetArn=target_arn):
        ids.update(d["deploymentId"] for d in page["deployments"])
    return ids


def _retire(gg, deployment_id: str) -> None:
    """Cancel an ACTIVE deployment, then delete it; only not-found counts as gone."""
    try:
        if gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"] == "ACTIVE":
            gg.cancel_deployment(deploymentId=deployment_id)
            deadline = time.monotonic() + 60
            while gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"] == "ACTIVE":
                if time.monotonic() > deadline:
                    raise AssertionError("deployment stayed ACTIVE 60s after its cancel")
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
    """ListDeployments refuses a targetArn naming an IoT thing type with ValidationException,
    while the thing ARN beside it lists the thing's own deployment.
    """
    gg = ctx.client("greengrassv2")
    iot = ctx.client("iot")

    thing = ctx.unique_name("sim2real-ggv2-tt-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(lambda: _drop_thing(iot, thing))
    assert re.fullmatch(
        rf"arn:[^:]+:iot:{re.escape(ctx.region)}:{ctx.account}:thing/{re.escape(thing)}", thing_arn
    ), f"CreateThing returned an ARN of unexpected form: {thing_arn!r}"

    dep_id = gg.create_deployment(
        targetArn=thing_arn, deploymentName=thing, tags={"sim2real": "thing-type-target"}
    )["deploymentId"]
    ctx.on_cleanup(lambda d=dep_id: _retire(gg, d))
    assert isinstance(dep_id, str) and _DEPLOYMENT_ID.fullmatch(dep_id), (
        f"CreateDeployment returned a deploymentId that is not a lowercase UUID ({dep_id!r:.40})"
    )

    deadline = time.monotonic() + 60
    while dep_id not in (seen := _ids_for(gg, thing_arn)):
        if time.monotonic() > deadline:
            raise AssertionError(f"the thing's deployment never listed for it; saw {seen!r}")
        time.sleep(2)

    partition = thing_arn.split(":")[1]
    type_arn = f"arn:{partition}:iot:{ctx.region}:{ctx.account}:thingtype/{thing}"
    got = _refusal(lambda: gg.list_deployments(targetArn=type_arn))
    assert got == ("ValidationException", (
        f"1 validation error detected: Value '{type_arn}' at 'targetArn' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: "
        "arn:[^:]*:iot:[^:]*:[0-9]+:(thing|thinggroup)/.+"
    )), f"a thing type targetArn answered {got!r}"

    again = _ids_for(gg, thing_arn)
    assert dep_id in again, f"after the refusal the thing ARN no longer lists its deployment: {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
