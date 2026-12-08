"""put-integration-cache-key-parameter-undeclared-on-method-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-integration-cache-key-parameter-undeclared-on-method-rejected"
GROUP = "integration"
SERVICES = ["apigateway"]

_DECLARED = "method.request.querystring.color"
_UNDECLARED = "method.request.querystring.shade"
_TEMPLATES = {"application/json": '{"statusCode": 200}'}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A cache key must be one of the method's declared request parameters: PutIntegration naming
    an undeclared one is refused and stores nothing, while the declared neighbour is accepted.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_PutIntegration.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-ckp-undecl-"), description="sim2real undeclared cache key",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: ag.delete_rest_api(restApiId=a), "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(
        restApiId=api_id, resourceId=root, httpMethod="GET",
        authorizationType="AWS_IAM", requestParameters={_DECLARED: False},
    )

    got = _refusal(lambda: ag.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates=_TEMPLATES, cacheKeyParameters=[_UNDECLARED],
    ))
    want = ("BadRequestException", "Invalid cache key parameter specified")
    assert got == want, f"PutIntegration with an undeclared cache key answered {got!r}, expected {want!r}"

    absent = _refusal(lambda: ag.get_integration(restApiId=api_id, resourceId=root, httpMethod="GET"))
    assert absent == ("NotFoundException", "Invalid Integration identifier specified"), (
        f"after the refused put, GetIntegration answered {absent!r}; no integration should exist"
    )

    accepted = ag.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates=_TEMPLATES, cacheKeyParameters=[_DECLARED],
    )
    assert accepted.get("cacheKeyParameters") == [_DECLARED], (
        f"the declared cache key was answered with {accepted.get('cacheKeyParameters')!r}"
    )
    stored = ag.get_integration(restApiId=api_id, resourceId=root, httpMethod="GET")
    assert stored.get("cacheKeyParameters") == [_DECLARED], (
        f"GetIntegration after the accepted put returned {stored.get('cacheKeyParameters')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
