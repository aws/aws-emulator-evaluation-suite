"""stage-retag-existing-key-replaces-only-that-value."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stage-retag-existing-key-replaces-only-that-value"
GROUP = "tagging"
SERVICES = ["apigateway"]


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


def _converge(read, want, what, budget_s=60.0):
    """Re-read until ``read()`` equals ``want``; a tag write may surface on a later read."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} read {got!r}, expected {want!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource with a key the stage already carries replaces that value instead of failing,
    keeps the stage's other tags, and is seen alike by GetTags and GetStage; the API is untouched.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/set-up-tags.html
    """
    ag = ctx.client("apigateway")
    api_tags = {"sim2real": CHECK, "owner": "api-team"}
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-retag-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags=api_tags)["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    deployment = ag.create_deployment(restApiId=api_id)["id"]

    first = {"sim2real": CHECK, "owner": "alpha", "tier": "bronze"}
    ag.create_stage(restApiId=api_id, stageName="blue", deploymentId=deployment, tags=first)
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName="blue"),
                             "NotFoundException"))
    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/blue"
    api_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}"

    _converge(lambda: ag.get_tags(resourceArn=stage_arn)["tags"], first, "the new stage's tags")

    ag.tag_resource(resourceArn=stage_arn, tags={"owner": "beta"})
    second = {"sim2real": CHECK, "owner": "beta", "tier": "bronze"}
    _converge(lambda: ag.get_tags(resourceArn=stage_arn)["tags"], second,
              "GetTags on the stage after retagging owner")
    _converge(lambda: ag.get_stage(restApiId=api_id, stageName="blue").get("tags"), second,
              "GetStage's tags after retagging owner")

    ag.tag_resource(resourceArn=stage_arn, tags={"owner": "beta"})
    again = ag.get_tags(resourceArn=stage_arn)["tags"]
    assert again == second, f"retagging owner with its current value changed the tags to {again!r}"

    api_now = ag.get_tags(resourceArn=api_arn)["tags"]
    assert api_now == api_tags, (
        f"retagging the stage changed the REST API's own tags to {api_now!r}, expected {api_tags!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
