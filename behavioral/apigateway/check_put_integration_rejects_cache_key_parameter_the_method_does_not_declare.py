"""put-integration-rejects-cache-key-parameter-the-method-does-not-declare."""
from __future__ import annotations

import time
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-integration-rejects-cache-key-parameter-the-method-does-not-declare"
GROUP = "integrations"
SERVICES = ["apigateway"]

_DECLARED = "method.request.header.x-shade"
_UNDECLARED = "method.request.querystring.shade"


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

def _refusal(fn):
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected PutIntegration to be refused, it was accepted: {result!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A cache key must be a request parameter the method declares: PutIntegration naming an
    undeclared one is refused and stores no integration, while the declared neighbour is accepted.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_PutIntegration.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-undeclkey-"), description="sim2real cache keys",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _delete_api(ctx, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    resource_id = ag.create_resource(restApiId=api_id, parentId=root, pathPart="tint")["id"]
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                  authorizationType="NONE", requestParameters={_DECLARED: False})

    def put(cache_keys):
        return ag.put_integration(
            restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
            requestTemplates={"application/json": '{"statusCode": 200}'},
            cacheKeyParameters=cache_keys)

    got = _refusal(lambda: put([_UNDECLARED]))
    want = ("BadRequestException", "Invalid cache key parameter specified")
    assert got == want, f"an undeclared cache key: expected {want!r}, got {got!r}"

    absent = _refusal(lambda: ag.get_integration(restApiId=api_id, resourceId=resource_id,
                                                 httpMethod="GET"))
    assert absent == ("NotFoundException", "Invalid Integration identifier specified"), (
        f"the refused put should leave the method without an integration, got {absent!r}"
    )

    accepted = put([_DECLARED])
    assert accepted.get("cacheKeyParameters") == [_DECLARED], (
        f"the declared header should be accepted as a cache key, got "
        f"{accepted.get('cacheKeyParameters')!r}"
    )
    read = ag.get_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET")
    assert read.get("cacheKeyParameters") == [_DECLARED], (
        f"GetIntegration should report the declared cache key, got "
        f"{read.get('cacheKeyParameters')!r}"
    )

    again = _refusal(lambda: put([_DECLARED, _UNDECLARED]))
    assert again == want, (
        f"one undeclared key beside a declared one: expected {want!r}, got {again!r}"
    )
    kept = ag.get_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET")
    assert kept.get("cacheKeyParameters") == [_DECLARED], (
        f"the refused replacement should leave the stored cache keys as they were, got "
        f"{kept.get('cacheKeyParameters')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
