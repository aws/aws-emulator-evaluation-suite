"""update-usage-plan-add-stage-already-reached-by-its-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-usage-plan-add-stage-already-reached-by-its-key-rejected"
GROUP = "overly-permissive"
SERVICES = ["apigateway"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_rest_api(ag, api_id: str) -> None:
    """DeleteRestApi is rate limited per account; that refusal alone is retried, backing off."""
    for attempt in range(10):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 30))


def _delete_plan(ag, plan_id: str) -> None:
    """Unbind whatever stages the plan holds now, then delete it."""
    try:
        stages = ag.get_usage_plan(usagePlanId=plan_id).get("apiStages", [])
        if stages:
            ag.update_usage_plan(usagePlanId=plan_id, patchOperations=[
                {"op": "remove", "path": "/apiStages", "value": f"{s['apiId']}:{s['stage']}"}
                for s in stages])
        ag.delete_usage_plan(usagePlanId=plan_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the update to be refused, but it returned {got!r}")


def _stage_refs(ag, plan_id: str) -> set[str]:
    return {f"{s['apiId']}:{s['stage']}"
            for s in ag.get_usage_plan(usagePlanId=plan_id).get("apiStages", [])}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Adding a stage to a usage plan is refused when one of the plan's keys already reaches that
    stage through another plan; the plan keeps its stages, a stage no key reaches is added, and
    the refused add succeeds once the key leaves the other plan.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-usage-plans.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("addstage-"),
                                endpointConfiguration={"types": ["REGIONAL"]})["id"]
    ctx.on_cleanup(lambda: _delete_rest_api(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET",
                  authorizationType="NONE", apiKeyRequired=True)
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    deployment = ag.create_deployment(restApiId=api_id)["id"]
    for stage in ("red", "blue", "green"):
        ag.create_stage(restApiId=api_id, stageName=stage, deploymentId=deployment)
        ctx.on_cleanup(_teardown(lambda s=stage: ag.delete_stage(restApiId=api_id, stageName=s),
                                 "NotFoundException"))

    holder = ag.create_usage_plan(name=ctx.unique_name("addstage-holder-"),
                                  apiStages=[{"apiId": api_id, "stage": "red"}])["id"]
    ctx.on_cleanup(lambda: _delete_plan(ag, holder))
    grower = ag.create_usage_plan(name=ctx.unique_name("addstage-grower-"),
                                  apiStages=[{"apiId": api_id, "stage": "blue"}])["id"]
    ctx.on_cleanup(lambda: _delete_plan(ag, grower))

    key_id = ag.create_api_key(name=ctx.unique_name("addstage-key-"), enabled=True)["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_api_key(apiKey=key_id), "NotFoundException"))
    for plan_id in (holder, grower):
        ag.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")
        ctx.on_cleanup(_teardown(
            lambda p=plan_id: ag.delete_usage_plan_key(usagePlanId=p, keyId=key_id),
            "NotFoundException"))

    def add_stage(stage: str):
        return ag.update_usage_plan(usagePlanId=grower, patchOperations=[
            {"op": "add", "path": "/apiStages", "value": f"{api_id}:{stage}"}])

    code, message = _rejection(lambda: add_stage("red"))
    expected = (
        f"Usage Plan {grower} cannot be added because API Key {key_id} cannot reference "
        f"multiple Usage Plans with the same API Stage: {api_id}/red"
    )
    assert (code, message) == ("ConflictException", expected), (
        f"adding a stage the key already reaches gave {code!r}: {message!r}"
    )
    assert _stage_refs(ag, grower) == {f"{api_id}:blue"}, (
        f"the refused update changed the plan's stages to {sorted(_stage_refs(ag, grower))!r}"
    )

    add_stage("green")
    assert _stage_refs(ag, grower) == {f"{api_id}:blue", f"{api_id}:green"}, (
        f"adding a stage no key reaches left {sorted(_stage_refs(ag, grower))!r}"
    )

    ag.delete_usage_plan_key(usagePlanId=holder, keyId=key_id)
    add_stage("red")
    assert _stage_refs(ag, grower) == {f"{api_id}:{s}" for s in ("blue", "green", "red")}, (
        f"once the key left the other plan the add left {sorted(_stage_refs(ag, grower))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
