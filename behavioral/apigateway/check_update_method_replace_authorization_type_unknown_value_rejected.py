"""update-method-replace-authorization-type-unknown-value-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-method-replace-authorization-type-unknown-value-rejected"
GROUP = "method-authorization"
SERVICES = ["apigateway"]

# The refusal ends with the accepted types; that list is the service's own and may grow.
_HEAD = "Invalid AuthorizationType specified. Valid options are "
_TYPE_LIST = re.compile(r"[A-Z_]+(?:,[A-Z_]+)*")
_DOCUMENTED = {"NONE", "AWS_IAM", "CUSTOM", "COGNITO_USER_POOLS"}

_ALNUM = set("abcdefghijklmnopqrstuvwxyz0123456789")


def _rejection(fn):
    """(code, HTTP status, message) when fn() is refused; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        error = exc.response.get("Error", {})
        return error.get("Code"), status, error.get("Message")
    raise AssertionError(f"expected UpdateMethod to be refused; it returned {answer!r}")


def _id_like(value) -> bool:
    """API Gateway mints 6- to 10-character lower-case alphanumeric ids."""
    return isinstance(value, str) and 6 <= len(value) <= 10 and set(value) <= _ALNUM


def _remove_api(apigw, api_id: str, ctx) -> None:
    """Delete the REST API, backing off while DeleteRestApi's account pacing answers 429."""
    wait_s = 5.0
    for _ in range(10):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or (ctx.time_left() or 900.0) < wait_s + 5:
                raise
        # poll-interval: the delete is paced account-wide, so each retry waits longer
        time.sleep(wait_s)
        wait_s = min(wait_s * 2, 30.0)
    raise AssertionError(f"REST API {api_id!r} was still refused for pacing after 10 deletes")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateMethod replacing /authorizationType with a value outside the enum is refused and
    the method keeps NONE; replacing it with AWS_IAM then takes effect on the same method.
    """
    apigw = ctx.client("apigateway")
    created = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-authpatch-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = created["id"]
    ctx.on_cleanup(lambda aid=api_id: _remove_api(apigw, aid, ctx))
    assert _id_like(api_id), f"CreateRestApi id has an unexpected shape (length {len(api_id)})"

    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    assert _id_like(root), f"the root resource id has an unexpected shape: {root!r}"
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")

    def method():
        return apigw.get_method(restApiId=api_id, resourceId=root, httpMethod="GET")

    def patch(value: str):
        return apigw.update_method(
            restApiId=api_id, resourceId=root, httpMethod="GET",
            patchOperations=[{"op": "replace", "path": "/authorizationType", "value": value}],
        )

    before = method()["authorizationType"]
    assert before == "NONE", f"the method was stored with authorizationType {before!r}"

    refused = _rejection(lambda: patch("BAR"))
    tail = (refused[2] or "").rpartition(" ")[2]
    assert refused == ("BadRequestException", 400, f"{_HEAD}{tail}"), (
        f"replacing /authorizationType with BAR answered {refused!r}"
    )
    assert _TYPE_LIST.fullmatch(tail), f"the refusal's type list is malformed: {tail!r}"
    options = set(tail.split(","))
    assert _DOCUMENTED <= options and "BAR" not in options, (
        f"the refusal listed the valid types {sorted(options)!r}"
    )
    after = method()["authorizationType"]
    assert after == "NONE", f"the refused patch still changed authorizationType to {after!r}"

    applied = patch("AWS_IAM")
    assert applied["authorizationType"] == "AWS_IAM", (
        f"the accepted patch echoed authorizationType {applied.get('authorizationType')!r}"
    )
    final = method()["authorizationType"]
    assert final == "AWS_IAM", f"GetMethod after the accepted patch read {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
