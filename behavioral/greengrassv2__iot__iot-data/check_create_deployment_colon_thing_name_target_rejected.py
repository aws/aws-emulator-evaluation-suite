"""create-deployment-colon-thing-name-target-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-deployment-colon-thing-name-target-rejected"
GROUP = "deployment-delivery"
SERVICES = ["greengrassv2", "iot", "iot-data"]

_MANAGED = "AWSManagedGreengrassV2Deployment"
_COLON_WORDING = "we currently do not support `:` in the Greengrass core device name or the Iot thing group name"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _named_shadows(data, thing: str) -> list:
    """Named shadows of ``thing``; a thing that never had one reads as an empty list."""
    try:
        return data.list_named_shadows_for_thing(thingName=thing)["results"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _deploy_or_refusal(ctx, ggv2, data, thing: str, arn: str):
    """``(code, message)`` of a refused deployment to ``arn``; an accepted one is torn down, then fails."""
    try:
        result = ggv2.create_deployment(
            targetArn=arn, deploymentName=ctx.unique_name("sim2real-xsvc-ggcn-"), tags={"sim2real": CHECK}
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    dep = result["deploymentId"]
    ctx.on_cleanup(_teardown(lambda: data.delete_thing_shadow(thingName=thing, shadowName=_MANAGED),
                             "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: ggv2.delete_deployment(deploymentId=dep), "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: ggv2.cancel_deployment(deploymentId=dep), "ResourceNotFoundException"))
    raise AssertionError(f"the deployment was expected to be refused but was created: {result!r}")


def _shadow_appears(data, thing: str, budget_s: float = 90.0) -> list:
    deadline = time.monotonic() + budget_s
    while True:
        names = _named_shadows(data, thing)
        if _MANAGED in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"no {_MANAGED} shadow on the control thing after {budget_s}s: {names!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """IoT accepts a thing name containing a colon, but CreateDeployment refuses that thing as a
    core-device target and writes it no managed deployment shadow; a colon-free thing is accepted.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/manual-installation.html
    """
    ggv2 = ctx.client("greengrassv2")
    iot = ctx.client("iot")
    data = ctx.client("iot-data")

    clean = ctx.unique_name("sim2real-xsvc-ggcn-")
    colon = clean.replace("ggcn-", "ggcn:", 1)
    colon_arn = iot.create_thing(thingName=colon)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=colon), "ResourceNotFoundException"))
    described = iot.describe_thing(thingName=colon)
    assert described["thingArn"] == colon_arn, f"the colon thing reads back as {described['thingArn']!r}"

    got = _deploy_or_refusal(ctx, ggv2, data, colon, colon_arn)
    code, message = got
    assert code == "ValidationException", f"a colon thing target gave code {code!r}: {message!r}"
    assert message.startswith("targetArn is invalid: ") and message.endswith(f"thing group name{colon_arn}"), (
        f"the refusal message does not open on the invalid targetArn and close on the thing ARN: {message!r}"
    )
    assert _COLON_WORDING in message, f"the refusal message does not name the colon restriction: {message!r}"

    clean_arn = iot.create_thing(thingName=clean)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=clean), "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: data.delete_thing_shadow(thingName=clean, shadowName=_MANAGED),
                             "ResourceNotFoundException"))
    control = ggv2.create_deployment(
        targetArn=clean_arn, deploymentName=ctx.unique_name("sim2real-xsvc-ggcnok-"), tags={"sim2real": CHECK}
    )
    ctrl_id = control["deploymentId"]
    ctx.on_cleanup(_teardown(lambda: ggv2.delete_deployment(deploymentId=ctrl_id), "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: ggv2.cancel_deployment(deploymentId=ctrl_id), "ResourceNotFoundException"))
    _shadow_appears(data, clean)

    # The control's shadow is the barrier: the refused target would have had its own by now.
    refused_side = _named_shadows(data, colon)
    assert _MANAGED not in refused_side, f"the refused colon thing holds shadows {refused_side!r}"
    listed = ggv2.list_deployments(targetArn=clean_arn)["deployments"]
    assert [d["deploymentId"] for d in listed] == [ctrl_id], (
        f"ListDeployments for the control thing returned {[d['deploymentId'] for d in listed]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
