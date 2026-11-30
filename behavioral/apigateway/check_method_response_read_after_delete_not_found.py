"""method-response-read-after-delete-not-found."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "method-response-read-after-delete-not-found"
GROUP = "method-responses"
SERVICES = ["apigateway"]

_GONE = ("NotFoundException", "Invalid Response status code specified")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message, HTTP status) of the error ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"]["Message"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting one method response makes reads and patches of that status code fail 404 while
    the sibling status code stays intact, and the deleted code can be defined again.
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-mresp-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    resource_id = ag.create_resource(
        restApiId=api_id, parentId=ag.get_resources(restApiId=api_id)["items"][0]["id"], pathPart="orders"
    )["id"]
    target = {"restApiId": api_id, "resourceId": resource_id, "httpMethod": "PUT"}

    ag.put_method(**target, authorizationType="NONE")
    ag.put_method_response(
        **target, statusCode="201",
        responseParameters={"method.response.header.Location": True},
        responseModels={"application/json": "Empty"},
    )
    ag.put_method_response(
        **target, statusCode="409", responseModels={"application/json": "Error"},
    )

    # Positive control: the status code reads back before it is deleted.
    before = ag.get_method_response(**target, statusCode="201")
    assert before["responseParameters"] == {"method.response.header.Location": True}, (
        f"201 responseParameters before delete were {before.get('responseParameters')!r}"
    )

    ag.delete_method_response(**target, statusCode="201")

    got = _refusal(lambda: ag.get_method_response(**target, statusCode="201"))
    assert got == (*_GONE, 404), f"GetMethodResponse on the deleted 201 answered {got!r}"

    patched = _refusal(lambda: ag.update_method_response(
        **target, statusCode="201",
        patchOperations=[{"op": "add", "path": "/responseParameters/method.response.header.ETag", "value": "false"}],
    ))
    assert patched == (*_GONE, 404), f"UpdateMethodResponse on the deleted 201 answered {patched!r}"

    sibling = ag.get_method_response(**target, statusCode="409")
    assert sibling["responseModels"] == {"application/json": "Error"}, (
        f"the 409 sibling's responseModels changed to {sibling.get('responseModels')!r}"
    )
    remaining = ag.get_method(**target).get("methodResponses", {})
    assert sorted(remaining) == ["409"], f"GetMethod lists method responses {sorted(remaining)} after deleting 201"

    again = ag.put_method_response(**target, statusCode="201")
    assert again["statusCode"] == "201", f"redefining 201 returned statusCode {again.get('statusCode')!r}"
    reread = ag.get_method_response(**target, statusCode="201")
    assert "responseParameters" not in reread, (
        f"the redefined 201 inherited the deleted one's parameters: {reread.get('responseParameters')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
