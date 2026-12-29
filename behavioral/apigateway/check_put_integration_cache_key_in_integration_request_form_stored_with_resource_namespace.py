"""put-integration-cache-key-in-integration-request-form-stored-with-resource-namespace."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-integration-cache-key-in-integration-request-form-stored-with-resource-namespace"
GROUP = "integration-caching"
SERVICES = ["apigateway"]

_METHOD_PARAM = "method.request.querystring.flavour"
_QS_KEY = "integration.request.querystring.flavour"
_HEADER_KEY = "integration.request.header.x-flavour"
_TEMPLATES = {"application/json": '{"statusCode": 200}'}


def _api_gone(ag, api_id):
    """Delete the REST API, backing off while DeleteRestApi is rate limited; not-found is done."""
    pause = 2.0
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
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _stored_views(ag, api_id, res_id):
    """The integration as GetIntegration and as GetMethod's embedded methodIntegration report it."""
    direct = ag.get_integration(restApiId=api_id, resourceId=res_id, httpMethod="GET")
    via_method = ag.get_method(restApiId=api_id, resourceId=res_id, httpMethod="GET")["methodIntegration"]
    return direct, via_method


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A cache key named as integration.request.<location>.<name> is accepted for a parameter the
    integration maps, stored as sent, and the cache namespace defaults to the resource id.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-caching.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-ckform-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": "cache-key-form"},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _api_gone(ag, a))
    root_id = ag.get_resources(restApiId=api_id)["items"][0]["id"]
    res_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="flavours")["id"]
    assert res_id and res_id != root_id, f"CreateResource answered id {res_id!r}"

    ag.put_method(restApiId=api_id, resourceId=res_id, httpMethod="GET", authorizationType="NONE",
                  requestParameters={_METHOD_PARAM: False})

    qs_put = ag.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", type="MOCK",
        requestTemplates=_TEMPLATES,
        requestParameters={_QS_KEY: _METHOD_PARAM},
        cacheKeyParameters=[_QS_KEY],
    )
    assert qs_put.get("cacheKeyParameters") == [_QS_KEY], (
        f"PutIntegration with a mapped query-string cache key answered "
        f"{qs_put.get('cacheKeyParameters')!r}, expected {[_QS_KEY]!r}"
    )
    assert qs_put.get("cacheNamespace") == res_id, (
        f"without a cacheNamespace the integration's namespace should be the resource id "
        f"{res_id!r}, got {qs_put.get('cacheNamespace')!r}"
    )
    direct, via_method = _stored_views(ag, api_id, res_id)
    for label, view in (("GetIntegration", direct), ("GetMethod", via_method)):
        assert (view.get("cacheKeyParameters"), view.get("cacheNamespace")) == ([_QS_KEY], res_id), (
            f"{label} reads cacheKeyParameters {view.get('cacheKeyParameters')!r} and namespace "
            f"{view.get('cacheNamespace')!r}, expected {[_QS_KEY]!r} and the resource id"
        )
        assert view.get("requestParameters") == {_QS_KEY: _METHOD_PARAM}, (
            f"{label} reads requestParameters {view.get('requestParameters')!r}"
        )

    # A header destination is another integration.request location; the overwrite replaces the key.
    hdr_put = ag.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", type="MOCK",
        requestTemplates=_TEMPLATES,
        requestParameters={_HEADER_KEY: _METHOD_PARAM},
        cacheKeyParameters=[_HEADER_KEY],
    )
    assert hdr_put.get("cacheKeyParameters") == [_HEADER_KEY], (
        f"PutIntegration with a mapped header cache key answered {hdr_put.get('cacheKeyParameters')!r}"
    )
    direct, via_method = _stored_views(ag, api_id, res_id)
    for label, view in (("GetIntegration", direct), ("GetMethod", via_method)):
        assert view.get("cacheKeyParameters") == [_HEADER_KEY], (
            f"{label} after the header put reads {view.get('cacheKeyParameters')!r}, "
            f"expected only {[_HEADER_KEY]!r}"
        )
        assert view.get("cacheNamespace") == res_id, (
            f"{label} namespace after the overwrite is {view.get('cacheNamespace')!r}, expected the resource id"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
