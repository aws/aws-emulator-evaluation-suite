"""put-integration-defaults-connection-type-to-internet."""
from __future__ import annotations

import random
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-integration-defaults-connection-type-to-internet"
GROUP = "integrations"
SERVICES = ["apigateway"]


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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An HTTP integration put with no connectionType is stored as INTERNET with no connectionId,
    on the integration and on its method, and a patch to VPC_LINK without a link is refused.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_PutIntegration.html
    """
    ag = ctx.client("apigateway")
    api_id = _throttle_safe(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-conntype-"),
        description="sim2real integration connection type default",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_gone_ok(lambda: ag.delete_rest_api(restApiId=api_id)))
    root = [r for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/"]
    assert len(root) == 1, f"a new API has {len(root)} root resources"

    res_id = _throttle_safe(lambda: ag.create_resource(
        restApiId=api_id, parentId=root[0]["id"], pathPart="inventory"))["id"]
    ctx.on_cleanup(_gone_ok(lambda: ag.delete_resource(restApiId=api_id, resourceId=res_id)))
    _throttle_safe(lambda: ag.put_method(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", authorizationType="AWS_IAM"))

    # The backend is this API's own stage address; nothing here invokes it.
    backend = f"{ctx.api_url(api_id, 'backend')}/items"
    put = _throttle_safe(lambda: ag.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="GET",
        type="HTTP_PROXY", integrationHttpMethod="GET", uri=backend,
    ))
    assert put.get("connectionType") == "INTERNET", (
        f"PutIntegration without connectionType answered {put.get('connectionType')!r}"
    )
    assert "connectionId" not in put, f"an INTERNET integration carries {put.get('connectionId')!r}"

    stored = ag.get_integration(restApiId=api_id, resourceId=res_id, httpMethod="GET")
    assert (stored.get("connectionType"), stored.get("uri")) == ("INTERNET", backend), (
        f"GetIntegration reads connectionType={stored.get('connectionType')!r}, "
        f"uri={stored.get('uri')!r}"
    )
    method = ag.get_method(restApiId=api_id, resourceId=res_id, httpMethod="GET")
    via_method = method.get("methodIntegration", {}).get("connectionType")
    assert via_method == "INTERNET", f"GetMethod's integration reads connectionType {via_method!r}"

    got = _refusal(lambda: ag.update_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="GET",
        patchOperations=[{"op": "replace", "path": "/connectionType", "value": "VPC_LINK"}],
    ))
    expected = (
        "BadRequestException",
        "ConnectionId should be set to the vpcLinkId or stage variable on connection type VPC_LINK",
    )
    assert got == expected, f"switching to VPC_LINK without a link answered {got!r}"

    after = ag.get_integration(restApiId=api_id, resourceId=res_id, httpMethod="GET")
    assert after.get("connectionType") == "INTERNET" and "connectionId" not in after, (
        f"after the refused patch the integration reads {after.get('connectionType')!r}, "
        f"connectionId present={'connectionId' in after}"
    )

    # The legal neighbour: an explicit INTERNET patch is accepted and leaves the target as it was.
    explicit = ag.update_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="GET",
        patchOperations=[{"op": "replace", "path": "/connectionType", "value": "INTERNET"}],
    )
    assert explicit.get("connectionType") == "INTERNET", (
        f"an explicit INTERNET patch answered {explicit.get('connectionType')!r}"
    )
    final = ag.get_integration(restApiId=api_id, resourceId=res_id, httpMethod="GET")
    seen = (final.get("connectionType"), final.get("type"), final.get("httpMethod"), final.get("uri"))
    assert seen == ("INTERNET", "HTTP_PROXY", "GET", backend), (
        f"after the explicit INTERNET patch the integration reads connectionType={seen[0]!r}, "
        f"type={seen[1]!r}, httpMethod={seen[2]!r}, uri={seen[3]!r}"
    )
    assert "connectionId" not in final, (
        f"after the explicit INTERNET patch the integration carries {final.get('connectionId')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
