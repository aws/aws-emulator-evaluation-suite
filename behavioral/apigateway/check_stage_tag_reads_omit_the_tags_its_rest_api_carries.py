"""stage-tag-reads-omit-the-tags-its-rest-api-carries."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stage-tag-reads-omit-the-tags-its-rest-api-carries"
GROUP = "tagging"
SERVICES = ["apigateway"]


def _paced(fn, attempts: int = 8):
    """Call ``fn``, waiting out the control plane's per-account request pacing between tries."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(20.0, 2.0 * 2 ** attempt))
    raise AssertionError("unreachable")


def _drop_api(ag, api_id: str) -> None:
    try:
        _paced(lambda: ag.delete_rest_api(restApiId=api_id))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _tags_once_equal(ag, arn: str, label: str, want: dict, *, budget_s: float = 60.0) -> dict:
    """GetTags on ``arn`` until it equals ``want``; a tag write is read back after it settles."""
    deadline = time.monotonic() + budget_s
    while True:
        got = ag.get_tags(resourceArn=arn).get("tags", {})
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"GetTags on the {label} read {got!r}, expected {want!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tags on a REST API apply to its stages only for access control: GetTags and GetStage on a
    stage return just the stage's own tags, both before and after the API is re-tagged.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-tagging-supported-resources.html
    """
    ag = ctx.client("apigateway")
    api_tags = {"sim2real": CHECK, "costcenter": "api-level", "owner": "platform"}
    api_id = _paced(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-stgtags-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=api_tags,
    ))["id"]
    ctx.on_cleanup(lambda: _drop_api(ag, api_id))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    deployment = _paced(lambda: ag.create_deployment(restApiId=api_id))["id"]

    own = {"sim2real": "stage-direct", "costcenter": "stage-level"}
    _paced(lambda: ag.create_stage(restApiId=api_id, stageName="tagged", deploymentId=deployment,
                                   tags=own))
    _paced(lambda: ag.create_stage(restApiId=api_id, stageName="bare", deploymentId=deployment))

    api_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}"
    tagged_arn = f"{api_arn}/stages/tagged"
    bare_arn = f"{api_arn}/stages/bare"

    _tags_once_equal(ag, api_arn, "REST API", api_tags)
    _tags_once_equal(ag, tagged_arn, "tagged stage", own)
    _tags_once_equal(ag, bare_arn, "untagged stage", {})

    staged = ag.get_stage(restApiId=api_id, stageName="tagged").get("tags", {})
    assert staged == own, f"GetStage on the tagged stage carried {staged!r}, expected {own!r}"
    bare = ag.get_stage(restApiId=api_id, stageName="bare").get("tags", {})
    assert bare == {}, f"GetStage on the untagged stage carried {bare!r}, expected none"

    # A tag added to the API after the stages exist is read back on the API, never on a stage:
    # both stage reads are held over a window scaled from how long the API took to show it.
    ag.tag_resource(resourceArn=api_arn, tags={"release": "late"})
    started = time.monotonic()
    _tags_once_equal(ag, api_arn, "re-tagged REST API", {**api_tags, "release": "late"})
    window_s = max(10.0, 3.0 * (time.monotonic() - started))
    deadline = time.monotonic() + window_s
    stray: list = []
    while True:
        for stage, want in (("tagged", own), ("bare", {})):
            arn = f"{api_arn}/stages/{stage}"
            via_tags = ag.get_tags(resourceArn=arn).get("tags", {})
            via_stage = ag.get_stage(restApiId=api_id, stageName=stage).get("tags", {})
            for read, got in (("GetTags", via_tags), ("GetStage", via_stage)):
                if got != want:
                    stray.append((read, stage, got))
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert stray == [], (
        f"after re-tagging the API, stage reads differed from the stage's own tags: {stray!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
