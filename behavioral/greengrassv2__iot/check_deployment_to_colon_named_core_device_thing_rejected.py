"""deployment-to-colon-named-core-device-thing-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-to-colon-named-core-device-thing-rejected"
GROUP = "greengrass-targets"
SERVICES = ["greengrassv2", "iot"]
REFUSAL = (
    "targetArn is invalid: {target}. Please note that we currently do not support `:` in the "
    "Greengrass core device name or the Iot thing group name{target}"
)
TARGET_SHAPE = re.compile(r"arn:[a-z-]+:iot:[a-z0-9-]+:[0-9]{12}:thing/[A-Za-z0-9:_-]+")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[int, str, str]:
    """(HTTP status, Error.Code, Error.Message) of the refusal ``fn`` raises; success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"expected the request to be refused, it returned {result!r}")


def _retire_deployment(gg, deployment_id: str) -> None:
    """Cancels then deletes a deployment, waiting out the cancel before the delete is accepted."""
    _teardown(lambda: gg.cancel_deployment(deploymentId=deployment_id), "ResourceNotFoundException")()
    pause = 1.0
    for _ in range(8):
        try:
            gg.delete_deployment(deploymentId=deployment_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    gg.delete_deployment(deploymentId=deployment_id)


def _deployment_targets(gg) -> list[str]:
    """The targetArn of every deployment in the account and Region, all revisions included."""
    pages = gg.get_paginator("list_deployments").paginate(historyFilter="ALL")
    return [d["targetArn"] for page in pages for d in page["deployments"]]


def _assert_refused(got: tuple[int, str, str], want: tuple[int, str, str]) -> None:
    """The refusal, its target ARN reduced to its shape, equals the expected one."""
    assert got == want, f"deploying to a colon-named thing answered {got!r}, expected {want!r}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """IoT registers a thing whose name holds a colon, but Greengrass refuses it as a core device
    deployment target, with no deployment created, while a colon-free thing deploys normally.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/manual-installation.html
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")

    suffix = ctx.unique_name("sim2real-xsvc-")
    plain_core = f"{suffix}-core"
    colon_core = f"{suffix}:core"
    component = f"{suffix}-svc"

    plain_arn = iot.create_thing(thingName=plain_core)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=plain_core), "ResourceNotFoundException"))
    colon_arn = iot.create_thing(thingName=colon_core)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=colon_core), "ResourceNotFoundException"))

    stored = iot.describe_thing(thingName=colon_core)
    assert (stored["thingName"], stored["thingArn"]) == (colon_core, colon_arn), (
        f"IoT read back the colon-bearing thing as {(stored['thingName'], stored['thingArn'])!r}"
    )

    recipe = {
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": component,
        "ComponentVersion": "2.1.0",
        "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {"Run": "echo core-ready"}}],
    }
    version_arn = gg.create_component_version(
        inlineRecipe=json.dumps(recipe).encode(), tags={"sim2real": CHECK}
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: gg.delete_component(arn=version_arn), "ResourceNotFoundException"))
    components = {component: {"componentVersion": "2.1.0"}}

    # Positive control: the identical request naming the colon-free thing is accepted.
    accepted = gg.create_deployment(
        targetArn=plain_arn, deploymentName=f"{suffix}-single", components=components,
        tags={"sim2real": CHECK},
    )
    good_id = accepted["deploymentId"]
    ctx.on_cleanup(lambda: _retire_deployment(gg, good_id))
    good = gg.get_deployment(deploymentId=good_id)
    assert (good["targetArn"], good["deploymentStatus"]) == (plain_arn, "ACTIVE"), (
        f"the accepted deployment reads back as {(good['targetArn'], good['deploymentStatus'])!r}"
    )

    status, code, message = _refusal(lambda: gg.create_deployment(
        targetArn=colon_arn, deploymentName=f"{suffix}-colon", components=components,
        tags={"sim2real": CHECK},
    ))
    shaped = (status, code, TARGET_SHAPE.sub("{target}", message))
    _assert_refused(shaped, (400, "ValidationException", REFUSAL))

    targets = _deployment_targets(gg)
    assert colon_arn not in targets, (
        f"a deployment for the refused thing exists among {len(targets)} listed deployment(s)"
    )
    assert targets.count(plain_arn) == 1, (
        f"the colon-free thing carries {targets.count(plain_arn)} deployment(s), expected 1"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
