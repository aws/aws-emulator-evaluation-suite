"""tag-resource-on-a-stage-arn-tags-that-stage-alone-and-survives-redeploy."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-on-a-stage-arn-tags-that-stage-alone-and-survives-redeploy"
GROUP = "tagging"
SERVICES = ["apigateway"]


def _drop_api(ag, api_id: str) -> None:
    """DeleteRestApi is rate limited per account: back off on a throttle, at most 8 tries."""
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _settle(read, accept, what: str, budget_s: float = 60.0):
    """Re-read until ``accept`` holds, since a tag write may show late; raise naming the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if accept(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {got!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource on a stage ARN tags that stage: GetStage and GetTags of it show the tag, a later
    TagResource replaces its value, a redeploy keeps it, and neither the API nor a sibling stage gets it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/set-up-tags.html
    """
    ag = ctx.client("apigateway")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-stagetag-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": "stage-tagging"})["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))
    root = next(i["id"] for i in ag.get_resources(restApiId=api_id)["items"] if i["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.create_deployment(restApiId=api_id, stageName="blue")
    ag.create_deployment(restApiId=api_id, stageName="green")

    api_arn = f"arn:{partition}:apigateway:{ctx.region}::/restapis/{api_id}"
    blue_arn = f"{api_arn}/stages/blue"

    ag.tag_resource(resourceArn=blue_arn, tags={"cost-centre": "ledger-1"})
    _settle(lambda: ag.get_tags(resourceArn=blue_arn).get("tags", {}),
            lambda t: t.get("cost-centre") == "ledger-1",
            "GetTags of the tagged stage never showed cost-centre=ledger-1")
    stage_tags = ag.get_stage(restApiId=api_id, stageName="blue").get("tags", {})
    assert stage_tags.get("cost-centre") == "ledger-1", (
        f"GetStage of the tagged stage reads tags {stage_tags!r}, expected cost-centre=ledger-1"
    )

    ag.tag_resource(resourceArn=blue_arn, tags={"cost-centre": "ledger-2"})
    _settle(lambda: ag.get_stage(restApiId=api_id, stageName="blue").get("tags", {}),
            lambda t: t.get("cost-centre") == "ledger-2",
            "a second TagResource of the same key never replaced the value with ledger-2")

    ag.create_deployment(restApiId=api_id, stageName="blue", description="second snapshot")
    after = ag.get_stage(restApiId=api_id, stageName="blue")
    assert after.get("tags", {}).get("cost-centre") == "ledger-2", (
        f"after a redeploy to the stage its tags read {after.get('tags')!r}, expected cost-centre=ledger-2 kept"
    )

    api_tags = ag.get_tags(resourceArn=api_arn).get("tags", {})
    assert "cost-centre" not in api_tags and api_tags.get("sim2real") == "stage-tagging", (
        f"GetTags of the REST API reads {api_tags!r}: expected its own sim2real tag and no stage tag"
    )
    green = ag.get_stage(restApiId=api_id, stageName="green").get("tags", {})
    green_listed = ag.get_tags(resourceArn=f"{api_arn}/stages/green").get("tags", {})
    assert "cost-centre" not in green and "cost-centre" not in green_listed, (
        f"the sibling stage carries the tag: GetStage {green!r}, GetTags {green_listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
