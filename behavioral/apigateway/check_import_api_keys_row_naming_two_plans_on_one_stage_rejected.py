"""import-api-keys-row-naming-two-plans-on-one-stage-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-api-keys-row-naming-two-plans-on-one-stage-rejected"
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


def _purge_api(ag, api_id: str) -> None:
    """DeleteRestApi is rate limited per account; only that refusal is retried, with backoff."""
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


def _purge_plan(ag, plan_id: str, stage_ref: str) -> None:
    try:
        ag.update_usage_plan(usagePlanId=plan_id, patchOperations=[
            {"op": "remove", "path": "/apiStages", "value": stage_ref}])
        ag.delete_usage_plan(usagePlanId=plan_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the import to be refused, but it returned {out!r}")


def _holders(ag, value: str) -> list[str]:
    ids = []
    for page in ag.get_paginator("get_api_keys").paginate(includeValues=True):
        ids.extend(k["id"] for k in page.get("items", []) if k.get("value") == value)
    return ids


def _plan_values(ag, plan_id: str) -> set[str]:
    pages = ag.get_paginator("get_usage_plan_keys").paginate(usagePlanId=plan_id)
    return {k["value"] for page in pages for k in page.get("items", [])}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With failOnWarnings, a row whose UsagePlanIds names two plans covering one stage is refused, yet
    its key is kept in the first plan only; once the key leaves it, the row naming the second imports.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-usage-plans.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("twoplans-"),
                                endpointConfiguration={"types": ["REGIONAL"]})["id"]
    ctx.on_cleanup(lambda: _purge_api(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET",
                  authorizationType="NONE", apiKeyRequired=True)
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    deployment = ag.create_deployment(restApiId=api_id)["id"]
    ag.create_stage(restApiId=api_id, stageName="live", deploymentId=deployment)
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName="live"),
                             "NotFoundException"))
    plans = []
    for label in ("one", "two"):
        plan_id = ag.create_usage_plan(name=ctx.unique_name(f"twoplans-{label}-"),
                                       apiStages=[{"apiId": api_id, "stage": "live"}])["id"]
        ctx.on_cleanup(lambda p=plan_id: _purge_plan(ag, p, f"{api_id}:live"))
        plans.append(plan_id)

    value = f"twoplans{uuid.uuid4().hex}"
    name = ctx.unique_name("twoplans-key-")

    def body(plan_ids: str) -> bytes:
        return f'Name,Key,UsagePlanIds\n{name},{value},"{plan_ids}"\n'.encode()

    def drop_imported() -> None:
        """Every key holding the value leaves both plans and is deleted, whatever the import did."""
        for held in _holders(ag, value):
            for plan_id in plans:
                _teardown(lambda p=plan_id, k=held: ag.delete_usage_plan_key(usagePlanId=p, keyId=k),
                          "NotFoundException")()
            _teardown(lambda k=held: ag.delete_api_key(apiKey=k), "NotFoundException")()

    ctx.on_cleanup(drop_imported)
    code, message = _refused(lambda: ag.import_api_keys(
        body=body(f"{plans[0]},{plans[1]}"), format="csv", failOnWarnings=True))
    holders = _holders(ag, value)
    expected = (
        "Warnings found during import:\n"
        f"\tUsage Plan {plans[1]} cannot be added because API Key {name} cannot reference "
        f"multiple Usage Plans with the same API Stage: {api_id}:live"
    )
    assert (code, message) == ("BadRequestException", expected), (
        f"the two-plans-one-stage row gave {code!r}: {message!r}"
    )
    assert len(holders) == 1, f"after the refused import {len(holders)} key(s) hold the value"
    key_id = holders[0]
    kept = ag.get_api_key(apiKey=key_id)
    assert kept["name"] == name, f"the refused row's key is named {kept['name']!r}, not {name!r}"
    assert (value in _plan_values(ag, plans[0]), value in _plan_values(ag, plans[1])) == (
        True, False,
    ), "the refused row's key should sit in the first named plan only"

    ag.delete_usage_plan_key(usagePlanId=plans[0], keyId=key_id)
    result = ag.import_api_keys(body=body(plans[1]), format="csv", failOnWarnings=True)
    assert (result.get("ids"), result.get("warnings", [])) == ([key_id], []), (
        f"the one-plan re-import returned {len(result.get('ids') or [])} id(s), "
        f"same key: {result.get('ids') == [key_id]}, warnings {result.get('warnings')!r}"
    )
    assert (value in _plan_values(ag, plans[0]), value in _plan_values(ag, plans[1])) == (
        False, True,
    ), "once the key left the first plan, the second plan alone should hold it"
    assert _holders(ag, value) == [key_id], "the re-import made a second key holding the value"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
