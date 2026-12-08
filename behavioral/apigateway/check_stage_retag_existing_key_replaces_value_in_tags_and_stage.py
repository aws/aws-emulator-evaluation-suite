"""stage-retag-existing-key-replaces-value-in-tags-and-stage."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stage-retag-existing-key-replaces-value-in-tags-and-stage"
GROUP = "tagging"
SERVICES = ["apigateway"]

_STAGE = "blue"


def _wait_cap(ctx, cap_s):
    """The longer of 5 s and ``cap_s``, kept 30 s inside what the runner still allows."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _drop_api(apigw, api_id):
    """DeleteRestApi is rate limited per account: a throttled delete backs off, a bounded number of times."""

    def undo():
        pause = 2.0
        for attempt in range(8):
            try:
                apigw.delete_rest_api(restApiId=api_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NotFoundException":
                    return
                if code != "TooManyRequestsException" or attempt == 7:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return undo


def _converged(ctx, read, want, what):
    """Re-read until ``read()`` equals ``want``; raise naming the last value if it never does."""
    deadline = time.monotonic() + _wait_cap(ctx, 60.0)
    while True:
        got = read()
        if got == want:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} read {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource on a stage with a key it already carries replaces that value and keeps its
    other tags, as both GetTags and GetStage report; the parent API's own tags are untouched.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_TagResource.html
    """
    apigw = ctx.client("apigateway")
    api_tags = {"sim2real": CHECK}
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-retag-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=api_tags,
    )["id"]
    ctx.on_cleanup(_drop_api(apigw, api_id))

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    deployment = apigw.create_deployment(restApiId=api_id)["id"]

    initial = {"owner": "alpha", "tier": "gold"}
    made = apigw.create_stage(
        restApiId=api_id, stageName=_STAGE, deploymentId=deployment, tags=initial,
    )
    assert made.get("tags") == initial, f"CreateStage answered tags {made.get('tags')!r}, expected {initial!r}"

    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/{_STAGE}"
    api_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}"

    apigw.tag_resource(resourceArn=stage_arn, tags={"owner": "beta"})
    replaced = {"owner": "beta", "tier": "gold"}
    _converged(
        ctx, lambda: apigw.get_tags(resourceArn=stage_arn).get("tags"), replaced,
        "GetTags on the stage after re-tagging owner",
    )
    _converged(
        ctx, lambda: apigw.get_stage(restApiId=api_id, stageName=_STAGE).get("tags"), replaced,
        "GetStage after re-tagging owner",
    )

    # The same key with the same value again changes nothing.
    apigw.tag_resource(resourceArn=stage_arn, tags={"owner": "beta"})
    again = apigw.get_tags(resourceArn=stage_arn).get("tags")
    assert again == replaced, f"re-sending owner=beta left the stage tagged {again!r}, expected {replaced!r}"

    on_api = apigw.get_tags(resourceArn=api_arn).get("tags")
    assert on_api == api_tags, (
        f"tagging the stage left the parent API tagged {on_api!r}, expected only {api_tags!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
