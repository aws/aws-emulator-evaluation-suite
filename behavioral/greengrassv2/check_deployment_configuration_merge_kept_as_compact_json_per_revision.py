"""deployment-configuration-merge-kept-as-compact-json-per-revision."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-configuration-merge-kept-as-compact-json-per-revision"
GROUP = "deployment-configuration"
SERVICES = ["greengrassv2"]
DEPLOYMENT_ID_FORM = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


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


def _until(read, done, what: str, budget_s: float = 90.0):
    """Reads until ``done(value)`` holds; raises naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 0.5
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _retire_deployment(gg, deployment_id: str) -> None:
    """Cancels the deployment if it is still ACTIVE, then deletes it."""
    status = gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"]
    if status == "ACTIVE":
        gg.cancel_deployment(deploymentId=deployment_id)
        _until(lambda: gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"],
               lambda s: s != "ACTIVE", "the deployment to leave ACTIVE", budget_s=30.0)
    gg.delete_deployment(deploymentId=deployment_id)


def _target_history(gg, target_arn: str) -> set:
    """Every deployment id ListDeployments reports for the target, across all revisions."""
    pages = gg.get_paginator("list_deployments").paginate(targetArn=target_arn, historyFilter="ALL")
    return {d["deploymentId"] for page in pages for d in page["deployments"]}


def _compact(text: str) -> str:
    """The JSON text re-serialized without insignificant whitespace, keys in their given order."""
    return json.dumps(json.loads(text), separators=(",", ":"))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A deployment keeps each component's configurationUpdate merge as compact JSON of the sent
    document and its reset paths verbatim, and a later revision to the same target does not
    rewrite the earlier revision's configuration update.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/update-component-configurations.html
    """
    gg = ctx.client("greengrassv2")
    iot = ctx.client("iot")

    thing = ctx.unique_name("sim2real-ggcfg-core-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:iot:{re.escape(ctx.region)}:{ctx.account}:thing/{re.escape(thing)}",
                        thing_arn), f"CreateThing returned an ARN of unexpected form: {thing_arn!r}"

    component = ctx.unique_name("sim2real-ggcfg-comp-")
    recipe = {
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": component,
        "ComponentVersion": "1.0.0",
        "ComponentConfiguration": {
            "DefaultConfiguration": {"mode": "REQUEST", "network": {"port": 80}, "labels": []}
        },
        "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {"Run": "echo started"}}],
    }
    component_arn = gg.create_component_version(
        inlineRecipe=json.dumps(recipe).encode(), tags={"sim2real": CHECK}
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: gg.delete_component(arn=component_arn), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:greengrass:{re.escape(ctx.region)}:{ctx.account}:components:"
                        rf"{re.escape(component)}:versions:1\.0\.0", component_arn), (
        f"CreateComponentVersion returned a component ARN of unexpected form: {component_arn!r}"
    )
    state = _until(lambda: gg.describe_component(arn=component_arn)["status"]["componentState"],
                   lambda s: s in ("DEPLOYABLE", "FAILED"), "the component to finish validation")
    assert state == "DEPLOYABLE", f"the component version ended in state {state!r}"

    # Whitespace, a trailing-zero float, a nested list and a null exercise the stored form.
    first_merge = ' {  "mode" : "PUSH" ,\n  "network": { "port" : 8080, "ratio": 2.50 },  "labels": [ "a", "b" ], "owner": null } '
    first_reset = ["/network/port", "/labels"]
    second_merge = '{"mode":  "POLL"}'

    first = gg.create_deployment(
        targetArn=thing_arn,
        deploymentName=ctx.unique_name("sim2real-ggcfg-rev1-"),
        components={component: {"componentVersion": "1.0.0",
                                "configurationUpdate": {"merge": first_merge, "reset": first_reset}}},
        tags={"sim2real": CHECK},
    )["deploymentId"]
    ctx.on_cleanup(_teardown(lambda: _retire_deployment(gg, first), "ResourceNotFoundException"))
    assert DEPLOYMENT_ID_FORM.fullmatch(first), f"the first deploymentId is not a lowercase UUID: {first!r}"

    second = gg.create_deployment(
        targetArn=thing_arn,
        deploymentName=ctx.unique_name("sim2real-ggcfg-rev2-"),
        components={component: {"componentVersion": "1.0.0",
                                "configurationUpdate": {"merge": second_merge}}},
        tags={"sim2real": CHECK},
    )["deploymentId"]
    ctx.on_cleanup(_teardown(lambda: _retire_deployment(gg, second), "ResourceNotFoundException"))
    assert DEPLOYMENT_ID_FORM.fullmatch(second), f"the second deploymentId is not a lowercase UUID: {second!r}"
    assert second != first, "two creates returned the same deploymentId"

    latest = gg.get_deployment(deploymentId=second)
    assert latest["isLatestForTarget"] is True, (
        f"the second revision's isLatestForTarget is {latest['isLatestForTarget']!r}"
    )
    latest_update = latest["components"][component]["configurationUpdate"]
    assert latest_update == {"merge": _compact(second_merge)}, (
        f"the second revision's configurationUpdate is {latest_update!r}"
    )

    earlier = gg.get_deployment(deploymentId=first)
    assert earlier["isLatestForTarget"] is False, (
        f"the superseded revision's isLatestForTarget is {earlier['isLatestForTarget']!r}"
    )
    spec = earlier["components"][component]
    assert spec["componentVersion"] == "1.0.0", f"componentVersion read back {spec['componentVersion']!r}"
    stored = spec["configurationUpdate"]
    assert stored["merge"] == _compact(first_merge), (
        f"the first revision's merge reads back as {stored['merge']!r}, expected {_compact(first_merge)!r}"
    )
    assert json.loads(stored["merge"]) == json.loads(first_merge), (
        f"the stored merge decodes to {json.loads(stored['merge'])!r}"
    )
    assert stored["reset"] == first_reset, f"the first revision's reset reads back as {stored['reset']!r}"

    history = _until(lambda: _target_history(gg, thing_arn), lambda ids: {first, second} <= ids,
                     "both revisions to list for the target")
    assert history == {first, second}, (
        f"ListDeployments ALL for the target holds {len(history)} deployment(s), expected the 2 created"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
