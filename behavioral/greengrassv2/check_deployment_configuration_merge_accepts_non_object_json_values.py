"""deployment-configuration-merge-accepts-non-object-json-values."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-configuration-merge-accepts-non-object-json-values"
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


def _poll(read, ok, label: str, budget_s: float = 90.0):
    """Returns the first value of ``read()`` that satisfies ``ok``; raises with ``label`` on timeout."""
    deadline = time.monotonic() + budget_s
    delay = 0.5
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} did not happen in {budget_s:.0f}s; last read {got!r}")
        time.sleep(delay)
        delay = min(2.0, delay * 2)


def _remove_deployment(gg, deployment_id: str) -> None:
    """Cancels an ACTIVE deployment and waits for it to settle, then deletes it."""
    if gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"] == "ACTIVE":
        gg.cancel_deployment(deploymentId=deployment_id)
        _poll(lambda: gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"],
              lambda s: s != "ACTIVE", "the deployment leaving ACTIVE", budget_s=30.0)
    gg.delete_deployment(deploymentId=deployment_id)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateDeployment accepts a configurationUpdate merge whose JSON is an array or a bare
    number rather than an object, and GetDeployment returns each as its compact JSON text.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/update-component-configurations.html
    """
    gg = ctx.client("greengrassv2")
    iot = ctx.client("iot")

    target = ctx.unique_name("sim2real-ggnonobj-thing-")
    target_arn = iot.create_thing(thingName=target)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=target), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:iot:{re.escape(ctx.region)}:{ctx.account}:thing/{re.escape(target)}",
                        target_arn), f"CreateThing returned a thing ARN of unexpected form: {target_arn!r}"

    comp = ctx.unique_name("sim2real-ggnonobj-comp-")
    recipe = {
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": comp,
        "ComponentVersion": "0.3.1",
        "ComponentConfiguration": {"DefaultConfiguration": {"level": "info"}},
        "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {"Run": "echo up"}}],
    }
    comp_arn = gg.create_component_version(inlineRecipe=json.dumps(recipe).encode(),
                                           tags={"sim2real": CHECK})["arn"]
    ctx.on_cleanup(_teardown(lambda: gg.delete_component(arn=comp_arn), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:greengrass:{re.escape(ctx.region)}:{ctx.account}:components:"
                        rf"{re.escape(comp)}:versions:0\.3\.1", comp_arn), (
        f"CreateComponentVersion returned a component ARN of unexpected form: {comp_arn!r}"
    )
    settled = _poll(lambda: gg.describe_component(arn=comp_arn)["status"]["componentState"],
                    lambda s: s in ("DEPLOYABLE", "FAILED"), "component validation")
    assert settled == "DEPLOYABLE", f"the component settled in {settled!r}"

    cases = {"array": ' [ "x" , 2 , { "k" : true } ] ', "number": "  17 "}
    expected = {"array": '["x",2,{"k":true}]', "number": "17"}
    created = {}
    for label, merge in cases.items():
        dep = gg.create_deployment(
            targetArn=target_arn,
            deploymentName=ctx.unique_name(f"sim2real-ggnonobj-{label}-"),
            components={comp: {"componentVersion": "0.3.1", "configurationUpdate": {"merge": merge}}},
            tags={"sim2real": CHECK},
        )["deploymentId"]
        ctx.on_cleanup(_teardown(lambda d=dep: _remove_deployment(gg, d), "ResourceNotFoundException"))
        assert DEPLOYMENT_ID_FORM.fullmatch(dep), f"the {label} deploymentId is not a lowercase UUID: {dep!r}"
        created[label] = dep

    assert len(set(created.values())) == len(created), "two creates returned the same deploymentId"
    for label, dep in created.items():
        update = gg.get_deployment(deploymentId=dep)["components"][comp]["configurationUpdate"]
        assert update == {"merge": expected[label]}, (
            f"the {label} merge reads back as {update!r}, expected merge {expected[label]!r}"
        )
        assert json.loads(update["merge"]) == json.loads(cases[label]), (
            f"the stored {label} merge decodes to {json.loads(update['merge'])!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
