"""put-integration-undeclared-cache-key-parameter-rejected."""
from __future__ import annotations

import random
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-integration-undeclared-cache-key-parameter-rejected"
GROUP = "integrations"
SERVICES = ["apigateway"]

_DECLARED = "method.request.querystring.region"
_UNDECLARED = "method.request.querystring.city"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _throttle_safe(fn, *, attempts=8):
    """Run ``fn``, backing off only on TooManyRequestsException, the per-account call rate."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "TooManyRequestsException":
                raise
            if attempt == attempts - 1:
                raise
            time.sleep(min(8.0, 0.5 * (2 ** attempt)) + random.uniform(0, 0.3))
    raise AssertionError("unreachable: the last attempt returns or raises")


def _gone_ok(fn):
    """A teardown that treats NotFoundException as already deleted and raises anything else."""
    def undo():
        try:
            _throttle_safe(fn)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "NotFoundException":
                raise
    return undo


def _mock(ag, api_id, res_id, **extra):
    return _throttle_safe(lambda: ag.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'}, **extra,
    ))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An integration put without cache keys stores an empty cacheKeyParameters list; a cache key
    the method does not declare as a request parameter is refused, and a declared one is kept.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_PutIntegration.html
    """
    ag = ctx.client("apigateway")
    api_id = _throttle_safe(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-cachekey-"),
        description="sim2real integration cache key parameters",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_gone_ok(lambda: ag.delete_rest_api(restApiId=api_id)))
    root = [r for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/"]
    assert len(root) == 1, f"a new API has {len(root)} root resources"

    res_id = _throttle_safe(lambda: ag.create_resource(
        restApiId=api_id, parentId=root[0]["id"], pathPart="forecast"))["id"]
    ctx.on_cleanup(_gone_ok(lambda: ag.delete_resource(restApiId=api_id, resourceId=res_id)))
    _throttle_safe(lambda: ag.put_method(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", authorizationType="AWS_IAM",
        requestParameters={_DECLARED: False},
    ))

    plain = _mock(ag, api_id, res_id)
    assert plain.get("cacheKeyParameters") == [], (
        f"PutIntegration without cache keys answered cacheKeyParameters {plain.get('cacheKeyParameters')!r}"
    )
    stored = ag.get_integration(restApiId=api_id, resourceId=res_id, httpMethod="GET")
    assert stored.get("cacheKeyParameters") == [], (
        f"GetIntegration reads cacheKeyParameters {stored.get('cacheKeyParameters')!r}"
    )

    got = _refusal(lambda: _mock(ag, api_id, res_id, cacheKeyParameters=[_UNDECLARED]))
    expected = ("BadRequestException", "Invalid cache key parameter specified")
    assert got == expected, f"an undeclared cache key answered {got!r}, expected {expected!r}"
    unchanged = ag.get_integration(restApiId=api_id, resourceId=res_id, httpMethod="GET")
    assert unchanged.get("cacheKeyParameters") == [], (
        f"after the refused put the integration reads {unchanged.get('cacheKeyParameters')!r}"
    )

    # The legal neighbour: the parameter the method declares is accepted as a cache key.
    keyed = _mock(ag, api_id, res_id, cacheKeyParameters=[_DECLARED])
    assert keyed.get("cacheKeyParameters") == [_DECLARED], (
        f"a declared cache key answered {keyed.get('cacheKeyParameters')!r}"
    )
    method = ag.get_method(restApiId=api_id, resourceId=res_id, httpMethod="GET")
    via_method = method.get("methodIntegration", {}).get("cacheKeyParameters")
    assert via_method == [_DECLARED], f"GetMethod's integration reads cache keys {via_method!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
