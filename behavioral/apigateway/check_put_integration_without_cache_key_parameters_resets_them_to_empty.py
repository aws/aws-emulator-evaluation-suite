"""put-integration-without-cache-key-parameters-resets-them-to-empty."""
from __future__ import annotations

import time
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-integration-without-cache-key-parameters-resets-them-to-empty"
GROUP = "integrations"
SERVICES = ["apigateway"]

_PARAM = "method.request.querystring.colour"


def _delete_api(ctx, api_id):
    """DeleteRestApi admits about one call per 30 s per account: the SDK's own retries wait out a
    throttle inside one call, and a delete still throttled after them is tried again later."""
    ag = ctx.client("apigateway",
                    config=Config(retries={"mode": "standard", "total_max_attempts": 10}))
    for attempt in range(4):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 3:
                raise
        time.sleep(2.0 * 4 ** attempt)

def _views(ag, api_id, resource_id):
    """cacheKeyParameters as GetIntegration, GetMethod and GetResource each report it."""
    integration = ag.get_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET")
    method = ag.get_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET")
    resource = ag.get_resource(restApiId=api_id, resourceId=resource_id, embed=["methods"])
    return {
        "GetIntegration": integration.get("cacheKeyParameters"),
        "GetMethod": method["methodIntegration"].get("cacheKeyParameters"),
        "GetResource": resource["resourceMethods"]["GET"]["methodIntegration"].get(
            "cacheKeyParameters"),
    }


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """PutIntegration replaces the whole integration: one sent without cacheKeyParameters stores an
    empty list, even where the integration it replaces listed a declared cache key.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_PutIntegration.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-cachekeys-"), description="sim2real cache keys",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _delete_api(ctx, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    resource_id = ag.create_resource(restApiId=api_id, parentId=root, pathPart="paint")["id"]
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                  authorizationType="NONE", requestParameters={_PARAM: False})
    template = {"application/json": '{"statusCode": 200}'}

    plain = ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                               type="MOCK", requestTemplates=template)
    assert plain.get("cacheKeyParameters") == [], (
        f"PutIntegration without the member should answer cacheKeyParameters=[], got "
        f"{plain.get('cacheKeyParameters')!r}"
    )
    assert _views(ag, api_id, resource_id) == dict.fromkeys(
        ("GetIntegration", "GetMethod", "GetResource"), []), (
        f"every read of an integration put without cache keys should show [], got "
        f"{_views(ag, api_id, resource_id)!r}"
    )

    keyed = ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                               type="MOCK", requestTemplates=template,
                               cacheKeyParameters=[_PARAM])
    assert keyed.get("cacheKeyParameters") == [_PARAM], (
        f"PutIntegration naming the declared parameter should store it, got "
        f"{keyed.get('cacheKeyParameters')!r}"
    )
    stored = _views(ag, api_id, resource_id)
    assert stored == dict.fromkeys(("GetIntegration", "GetMethod", "GetResource"), [_PARAM]), (
        f"every read should show the stored cache key {_PARAM!r}, got {stored!r}"
    )

    replaced = ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                                  type="MOCK", requestTemplates=template)
    assert replaced.get("cacheKeyParameters") == [], (
        f"a replacing PutIntegration without the member should answer [], got "
        f"{replaced.get('cacheKeyParameters')!r}"
    )
    after = _views(ag, api_id, resource_id)
    assert after == dict.fromkeys(("GetIntegration", "GetMethod", "GetResource"), []), (
        f"after the replacing put every read should show [], not the earlier key: {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
