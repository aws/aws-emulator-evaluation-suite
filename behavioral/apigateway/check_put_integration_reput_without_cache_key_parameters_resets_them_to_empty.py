"""put-integration-reput-without-cache-key-parameters-resets-them-to-empty."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-integration-reput-without-cache-key-parameters-resets-them-to-empty"
GROUP = "integration"
SERVICES = ["apigateway"]

_COLOR = "method.request.querystring.color"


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


def _iam_method(ag, api_id: str, resource_id: str, verb: str) -> None:
    """An AWS_IAM-authorized method declaring the ``color`` query string parameter."""
    ag.put_method(
        restApiId=api_id, resourceId=resource_id, httpMethod=verb,
        authorizationType="AWS_IAM", requestParameters={_COLOR: False},
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutIntegration replaces the whole integration: a re-put that omits cacheKeyParameters
    leaves them empty rather than keeping the earlier list, and a first put without them is empty.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_PutIntegration.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-ckp-"), description="sim2real cache key reset",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: ag.delete_rest_api(restApiId=a), "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    _iam_method(ag, api_id, root, "GET")
    _iam_method(ag, api_id, root, "POST")

    keyed = ag.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
        cacheKeyParameters=[_COLOR],
    )
    assert keyed.get("cacheKeyParameters") == [_COLOR], (
        f"PutIntegration with one cache key answered {keyed.get('cacheKeyParameters')!r}"
    )
    stored = ag.get_integration(restApiId=api_id, resourceId=root, httpMethod="GET")
    assert stored.get("cacheKeyParameters") == [_COLOR], (
        f"GetIntegration after the keyed put returned {stored.get('cacheKeyParameters')!r}"
    )

    replaced = ag.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    assert replaced.get("cacheKeyParameters") == [], (
        f"a re-put without cacheKeyParameters answered {replaced.get('cacheKeyParameters')!r}, "
        f"expected []"
    )
    reread = ag.get_integration(restApiId=api_id, resourceId=root, httpMethod="GET")
    assert reread.get("cacheKeyParameters") == [], (
        f"GetIntegration after the re-put returned {reread.get('cacheKeyParameters')!r}, expected []"
    )
    via_method = ag.get_method(restApiId=api_id, resourceId=root, httpMethod="GET")
    embedded = via_method["methodIntegration"].get("cacheKeyParameters")
    assert embedded == [], f"GetMethod's methodIntegration carried cacheKeyParameters {embedded!r}"
    assert via_method["requestParameters"] == {_COLOR: False}, (
        f"the method's own requestParameters changed to {via_method['requestParameters']!r}"
    )

    fresh = ag.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="POST", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    assert fresh.get("cacheKeyParameters") == [], (
        f"a first put without cacheKeyParameters answered {fresh.get('cacheKeyParameters')!r}"
    )
    fresh_read = ag.get_integration(restApiId=api_id, resourceId=root, httpMethod="POST")
    assert fresh_read.get("cacheKeyParameters") == [], (
        f"GetIntegration of the never-keyed POST returned {fresh_read.get('cacheKeyParameters')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
