"""get-tags-on-deleted-stage-rejected-after-listing-only-direct-tags."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-tags-on-deleted-stage-rejected-after-listing-only-direct-tags"
GROUP = "tagging"
SERVICES = ["apigateway"]

_API_TAGS = {"sim2real": CHECK, "tier": "gold", "region-scope": "west"}
_STAGE_TAGS = {"sim2real": CHECK, "tier": "silver", "release": "candidate"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _tags_until(ag, arn, want, budget_s=60.0):
    """GetTags on ``arn`` polled until it equals ``want``; tag writes may land late."""
    deadline = time.monotonic() + budget_s
    while True:
        got = ag.get_tags(resourceArn=arn).get("tags", {})
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"GetTags returned {got!r}, expected exactly {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """GetTags on a stage lists only the tags set on that stage, never those it inherits from its
    REST API, and once the stage is deleted GetTags on its ARN is refused as not found.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-tagging-supported-resources.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-stagetags-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_API_TAGS,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    deployment_id = ag.create_deployment(restApiId=api_id)["id"]

    stage = "tagged"
    ag.create_stage(restApiId=api_id, stageName=stage, deploymentId=deployment_id,
                    tags=_STAGE_TAGS)
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName=stage),
                             "NotFoundException"))

    api_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}"
    stage_arn = f"{api_arn}/stages/{stage}"

    _tags_until(ag, api_arn, _API_TAGS)
    listed = _tags_until(ag, stage_arn, _STAGE_TAGS)
    assert "region-scope" not in listed, f"the stage's GetTags carries an API-only tag: {listed!r}"

    read = ag.get_stage(restApiId=api_id, stageName=stage).get("tags", {})
    assert read == _STAGE_TAGS, f"GetStage tags were {read!r}, expected exactly {_STAGE_TAGS!r}"

    ag.delete_stage(restApiId=api_id, stageName=stage)

    got = _refusal(lambda: ag.get_tags(resourceArn=stage_arn))
    want = ("NotFoundException", f"Stage {stage} on RestApi {api_id} was not found")
    assert got == want, f"GetTags on the deleted stage's ARN answered {got!r}, expected {want!r}"

    _tags_until(ag, api_arn, _API_TAGS)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
