"""canary-override-with-an-invalid-variable-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "canary-override-with-an-invalid-variable-name-rejected"
GROUP = "canary"
SERVICES = ["apigateway"]

_STAGE = "release"
_BAD_NAME = "flavour-mint"
_GOOD_NAME = "flavour_mint"


def _paced(call, attempts: int = 8):
    """Run ``call``, backing off only while the control plane answers TooManyRequestsException."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(20.0, 1.5 * 2**attempt))
    raise AssertionError("no attempt was made")


def _on_missing_ok(undo, *missing: str):
    """A cleanup that accepts only the resource's own not-found codes as already deleted."""

    def cleanup() -> None:
        try:
            _paced(undo, attempts=9)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return cleanup


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check, quoting it."""
    try:
        answer = _paced(call)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDeployment refuses a canary whose stageVariableOverrides names a variable with a hyphen,
    leaving the stage on its base deployment with no canary, and accepts the underscore neighbour.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/canary-release.html
    """
    ag = ctx.client("apigateway")
    api_id = _paced(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-canaryname-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK}))["id"]
    ctx.on_cleanup(_on_missing_ok(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in _paced(lambda: ag.get_resources(restApiId=api_id))["items"]
                if r["path"] == "/")
    where = {"restApiId": api_id, "resourceId": root, "httpMethod": "GET"}
    _paced(lambda: ag.put_method(authorizationType="AWS_IAM", **where))
    _paced(lambda: ag.put_integration(
        type="MOCK", requestTemplates={"application/json": '{"statusCode": 200}'}, **where))
    base_id = _paced(lambda: ag.create_deployment(restApiId=api_id))["id"]
    _paced(lambda: ag.create_stage(restApiId=api_id, stageName=_STAGE, deploymentId=base_id,
                                   variables={"tier": "base"}, tags={"sim2real": CHECK}))
    ctx.on_cleanup(_on_missing_ok(lambda: ag.delete_stage(restApiId=api_id, stageName=_STAGE),
                                  "NotFoundException"))

    got = _refusal(lambda: ag.create_deployment(
        restApiId=api_id, stageName=_STAGE,
        canarySettings={"percentTraffic": 10.0, "stageVariableOverrides": {_BAD_NAME: "mint"}}))
    assert got == ("BadRequestException", f"Invalid stage variable name: {_BAD_NAME}.  "
                                          "Please use names with only word characters."), (
        f"a hyphenated override name must be refused; got {got!r}")
    stage = _paced(lambda: ag.get_stage(restApiId=api_id, stageName=_STAGE))
    assert "canarySettings" not in stage and stage.get("deploymentId") == base_id, (
        f"the refused canary must leave the stage untouched; it reads deployment "
        f"{stage.get('deploymentId') == base_id!r} (base) and canary {stage.get('canarySettings')!r}")

    canary_id = _paced(lambda: ag.create_deployment(
        restApiId=api_id, stageName=_STAGE,
        canarySettings={"percentTraffic": 10.0, "stageVariableOverrides": {_GOOD_NAME: "mint"}}))["id"]
    canary = _paced(lambda: ag.get_stage(restApiId=api_id, stageName=_STAGE)).get("canarySettings", {})
    assert (canary.get("deploymentId"), canary.get("stageVariableOverrides")) == (
        canary_id, {_GOOD_NAME: "mint"}), f"control: the underscore name must be accepted; got {canary!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
