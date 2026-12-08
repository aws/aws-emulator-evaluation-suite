"""create-stage-with-fifty-one-tags-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-stage-with-fifty-one-tags-rejected"
GROUP = "stages"
SERVICES = ["apigateway"]

_TAG_LIMIT = 50


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn()`` raises; a success fails, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a success: {result!r}")


def _tag_map(count: int) -> dict[str, str]:
    """``count`` tags: the sweep tag plus numbered ones."""
    held = {"sim2real": CHECK}
    held.update({f"t{i:02d}": f"v{i}" for i in range(count - 1)})
    return held


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateStage keeps a stage created with 50 tags and refuses one with 51, creating no stage,
    because a stage holds at most 50 tags.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-execution-service-limits-table.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-apigw-stgtags-"),
        description="sim2real stage tag bound",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    deployment = ag.create_deployment(restApiId=api_id, description="sim2real tagged stages")["id"]

    full = _tag_map(_TAG_LIMIT)
    ag.create_stage(restApiId=api_id, stageName="held", deploymentId=deployment, tags=full)
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName="held"), "NotFoundException"))
    held_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/held"
    listed = ag.get_tags(resourceArn=held_arn).get("tags", {})
    assert listed == full, (
        f"a stage created with {_TAG_LIMIT} tags lists {len(listed)}; "
        f"missing {sorted(set(full) - set(listed))!r}, extra {sorted(set(listed) - set(full))!r}"
    )

    over = _tag_map(_TAG_LIMIT + 1)
    got = _refusal(lambda: ag.create_stage(restApiId=api_id, stageName="over", deploymentId=deployment, tags=over))
    assert got == (
        "BadRequestException", "Up to 50 tags can be set per resource. No tags were set on this request."
    ), (
        f"CreateStage with {len(over)} tags answered {got!r}"
    )
    gone = _refusal(lambda: ag.get_stage(restApiId=api_id, stageName="over"))
    assert gone == ("NotFoundException", "Invalid stage identifier specified"), (
        f"after the refused create, reading the stage answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
