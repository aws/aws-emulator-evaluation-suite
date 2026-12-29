"""put-integration-unmapped-integration-request-cache-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-integration-unmapped-integration-request-cache-key-rejected"
GROUP = "integration-caching"
SERVICES = ["apigateway"]

_SOURCE = "method.request.querystring.size"
_MAPPED = "integration.request.querystring.size"
_UNMAPPED = "integration.request.querystring.weight"
_TEMPLATES = {"application/json": '{"statusCode": 200}'}
_REFUSAL = ("BadRequestException", "Invalid cache key parameter specified")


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


def _refused(fn):
    """(code, message) of the refusal ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutIntegration refuses an integration.request cache key the integration does not map with
    BadRequestException, storing nothing, while the mapped neighbour is accepted.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-caching.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-ckunmapped-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": "cache-key-unmapped"},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _api_gone(ag, a))
    root_id = ag.get_resources(restApiId=api_id)["items"][0]["id"]
    ag.put_method(restApiId=api_id, resourceId=root_id, httpMethod="GET", authorizationType="NONE",
                  requestParameters={_SOURCE: False})

    def put(cache_keys):
        return ag.put_integration(
            restApiId=api_id, resourceId=root_id, httpMethod="GET", type="MOCK",
            requestTemplates=_TEMPLATES, requestParameters={_MAPPED: _SOURCE},
            cacheKeyParameters=cache_keys,
        )

    # The first put names a key no mapping produces: nothing is created.
    got = _refused(lambda: put([_UNMAPPED]))
    assert got == _REFUSAL, f"an unmapped integration.request cache key was answered {got!r}, expected {_REFUSAL!r}"
    absent = _refused(lambda: ag.get_integration(restApiId=api_id, resourceId=root_id, httpMethod="GET"))
    assert absent == ("NotFoundException", "Invalid Integration identifier specified"), (
        f"after the refused first put GetIntegration answered {absent!r}, expected no integration"
    )

    # The legal neighbour: the key the integration maps.
    accepted = put([_MAPPED])
    assert accepted.get("cacheKeyParameters") == [_MAPPED], (
        f"the mapped cache key was answered {accepted.get('cacheKeyParameters')!r}"
    )

    # A refused overwrite leaves the stored integration as it was.
    again = _refused(lambda: put([_MAPPED, _UNMAPPED]))
    assert again == _REFUSAL, f"a list holding one unmapped key was answered {again!r}, expected {_REFUSAL!r}"
    kept = ag.get_integration(restApiId=api_id, resourceId=root_id, httpMethod="GET")
    assert (kept.get("cacheKeyParameters"), kept.get("requestParameters")) == ([_MAPPED], {_MAPPED: _SOURCE}), (
        f"after the refused overwrite the integration reads cacheKeyParameters "
        f"{kept.get('cacheKeyParameters')!r} and requestParameters {kept.get('requestParameters')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
