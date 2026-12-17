"""colon-thing-name-core-device-deployment-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "colon-thing-name-core-device-deployment-rejected"
GROUP = "core-device-name"
SERVICES = ["greengrassv2", "iot"]

_COLON_NOTE = ("Please note that we currently do not support `:` in the Greengrass core device "
               "name or the Iot thing group name")


def _refused(call):
    """``(code, message)`` from the refusal; a success raises naming what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, got a success with keys {sorted(answer)!r}")


def _unless_missing(undo, *missing):
    """Cleanup that accepts only the named not-found codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _close_deployment(gg, deployment_id):
    """Cancel an ACTIVE deployment, wait until it leaves ACTIVE, then delete it."""
    try:
        status = gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status == "ACTIVE":
        gg.cancel_deployment(deploymentId=deployment_id)
        deadline = time.monotonic() + 60
        while gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"] == "ACTIVE":
            if time.monotonic() > deadline:
                raise AssertionError(f"deployment {deployment_id} still ACTIVE after cancel")
            time.sleep(2)
    _unless_missing(lambda: gg.delete_deployment(deploymentId=deployment_id),
                    "ResourceNotFoundException")()


def _deployment_ids(gg, target_arn):
    return [d["deploymentId"]
            for page in gg.get_paginator("list_deployments").paginate(
                targetArn=target_arn, historyFilter="ALL")
            for d in page["deployments"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """IoT accepts a thing name containing a colon, but Greengrass refuses that thing as a
    deployment target and leaves it unchanged; the same name without the colon deploys.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/manual-installation.html
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")

    base = ctx.unique_name("sim2real-xsvc-gg-")
    colon_name = f"{base}:edge"
    plain_name = f"{base}-edge"

    colon_arn = iot.create_thing(thingName=colon_name)["thingArn"]
    ctx.on_cleanup(_unless_missing(lambda: iot.delete_thing(thingName=colon_name),
                                   "ResourceNotFoundException"))
    plain_arn = iot.create_thing(thingName=plain_name)["thingArn"]
    ctx.on_cleanup(_unless_missing(lambda: iot.delete_thing(thingName=plain_name),
                                   "ResourceNotFoundException"))

    stored = iot.describe_thing(thingName=colon_name)
    assert (stored["thingName"], stored["thingArn"]) == (colon_name, colon_arn), (
        f"IoT stored the colon thing as {stored['thingName']!r}, expected {colon_name!r}")

    got = _refused(lambda: gg.create_deployment(
        targetArn=colon_arn, deploymentName=base, components={}, tags={"sim2real": CHECK}))
    assert got == ("ValidationException",
                   f"targetArn is invalid: {colon_arn}. {_COLON_NOTE}{colon_arn}"), (
        f"a deployment to the colon thing answered code {got[0]!r}; message carries the note="
        f"{_COLON_NOTE in (got[1] or '')}, starts with the ARN form="
        f"{(got[1] or '').startswith('targetArn is invalid: arn:')}")

    ok = gg.create_deployment(targetArn=plain_arn, deploymentName=base, components={},
                              tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda d=ok["deploymentId"]: _close_deployment(gg, d))
    read = gg.get_deployment(deploymentId=ok["deploymentId"])
    assert (read["targetArn"], read["deploymentStatus"]) == (plain_arn, "ACTIVE"), (
        f"the colon-free neighbour's deployment reads back status {read['deploymentStatus']!r}; "
        f"target equal={read['targetArn'] == plain_arn}")
    listed = _deployment_ids(gg, plain_arn)
    assert listed == [ok["deploymentId"]], (
        f"ListDeployments for the neighbour thing lists {len(listed)} deployment(s); "
        f"own deployment present={ok['deploymentId'] in listed}")

    # IoT still holds the colon thing it accepted, unchanged by the refusal.
    after = iot.describe_thing(thingName=colon_name)
    assert (after["thingArn"], after["version"]) == (colon_arn, stored["version"]), (
        f"the colon thing changed after the refusal: version {stored['version']!r} -> "
        f"{after['version']!r}, arn equal={after['thingArn'] == colon_arn}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
