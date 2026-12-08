"""tag-resource-on-the-arn-of-an-uncreated-stage-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-on-the-arn-of-an-uncreated-stage-rejected"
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


def _refusal(call) -> tuple:
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource on the stage ARN of a stage name the API does not have is refused NotFound and
    tags nothing; once a stage of that name is deployed, the identical TagResource succeeds.
    """
    ag = ctx.client("apigateway")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-nostage-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": "stage-tag-refusal"})["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))
    root = next(i["id"] for i in ag.get_resources(restApiId=api_id)["items"] if i["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.create_deployment(restApiId=api_id, stageName="present")

    api_arn = f"arn:{partition}:apigateway:{ctx.region}::/restapis/{api_id}"
    wanted = {"owner": "team-a"}

    ag.tag_resource(resourceArn=f"{api_arn}/stages/present", tags=wanted)
    present = ag.get_stage(restApiId=api_id, stageName="present").get("tags", {})
    assert present.get("owner") == "team-a", f"the existing stage was not tagged: {present!r}"

    absent_arn = f"{api_arn}/stages/later"
    got = _refusal(lambda: ag.tag_resource(resourceArn=absent_arn, tags=wanted))
    want = ("NotFoundException", f"Stage later on RestApi {api_id} was not found")
    assert got == want, (
        f"TagResource on a stage the API does not have answered {got!r}, expected {want!r}"
    )
    missing = _refusal(lambda: ag.get_stage(restApiId=api_id, stageName="later"))
    assert missing == ("NotFoundException", "Invalid stage identifier specified"), (
        f"GetStage after the refused tag answered {missing!r}: the refusal must create no stage"
    )

    ag.create_deployment(restApiId=api_id, stageName="later")
    fresh = ag.get_stage(restApiId=api_id, stageName="later").get("tags", {})
    assert "owner" not in fresh, f"the stage created after the refusal already carries {fresh!r}"
    ag.tag_resource(resourceArn=absent_arn, tags=wanted)
    tagged = ag.get_stage(restApiId=api_id, stageName="later").get("tags", {})
    assert tagged.get("owner") == "team-a", (
        f"the identical TagResource after the stage was deployed left tags {tagged!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
