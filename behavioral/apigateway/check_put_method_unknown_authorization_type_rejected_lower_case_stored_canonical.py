"""put-method-unknown-authorization-type-rejected-lower-case-stored-canonical."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-method-unknown-authorization-type-rejected-lower-case-stored-canonical"
GROUP = "method-authorization"
SERVICES = ["apigateway"]

# The refusal ends with the accepted types; that list is the service's own and may grow.
_HEAD = "Invalid AuthorizationType specified. Valid options are "
_TYPE_LIST = re.compile(r"[A-Z_]+(?:,[A-Z_]+)*")
_DOCUMENTED = {"NONE", "AWS_IAM", "CUSTOM", "COGNITO_USER_POOLS"}
_ID_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789"


def _refusal(fn):
    """(code, HTTP status, message) of the ClientError fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return err.get("Code"), status, err.get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {result!r}")


def _is_id(value) -> bool:
    """A 6- to 10-character lower-case alphanumeric API Gateway identifier."""
    return isinstance(value, str) and 6 <= len(value) <= 10 and all(c in _ID_CHARS for c in value)


def _drop_api(apigw, api_id: str, ctx) -> None:
    """DeleteRestApi, retried while the account-wide delete pacing refuses it; gone is fine."""
    pause = 5.0
    for _ in range(10):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or (ctx.time_left() or 900.0) < pause + 5:
                raise
        # poll-interval: DeleteRestApi is paced per account; backing off is what it asks for
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"DeleteRestApi still paced after 10 attempts for API {api_id!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutMethod refuses authorizationType FOO with BadRequestException (400) and stores nothing,
    while the lower-case aws_iam is accepted and stored as the canonical AWS_IAM.
    """
    apigw = ctx.client("apigateway")
    api = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-authtype-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    ctx.on_cleanup(lambda aid=api_id: _drop_api(apigw, aid, ctx))
    assert _is_id(api_id), f"CreateRestApi returned an id of unexpected shape (len {len(api_id)})"

    root_id = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    leaf_id = apigw.create_resource(restApiId=api_id, parentId=root_id, pathPart="probe")["id"]
    assert _is_id(leaf_id), f"CreateResource returned an id of unexpected shape: {leaf_id!r}"

    def put(value: str):
        return apigw.put_method(
            restApiId=api_id, resourceId=leaf_id, httpMethod="GET", authorizationType=value
        )

    def read_method():
        return apigw.get_method(restApiId=api_id, resourceId=leaf_id, httpMethod="GET")

    got = _refusal(lambda: put("FOO"))
    tail = (got[2] or "").rpartition(" ")[2]
    assert got == ("BadRequestException", 400, f"{_HEAD}{tail}"), (
        f"PutMethod with authorizationType FOO answered {got!r}"
    )
    assert _TYPE_LIST.fullmatch(tail), f"the refusal's type list is malformed: {tail!r}"
    options = set(tail.split(","))
    assert _DOCUMENTED <= options and "FOO" not in options, (
        f"the refusal listed the valid types {sorted(options)!r}"
    )
    absent = _refusal(read_method)
    assert absent == ("NotFoundException", 404, "Invalid Method identifier specified"), (
        f"after the refused PutMethod GetMethod answered {absent!r}"
    )

    stored = put("aws_iam")
    assert stored["authorizationType"] == "AWS_IAM", (
        f"PutMethod with aws_iam echoed authorizationType {stored.get('authorizationType')!r}"
    )
    read = read_method()
    assert (read["httpMethod"], read["authorizationType"]) == ("GET", "AWS_IAM"), (
        f"GetMethod after PutMethod with aws_iam read {read.get('httpMethod')!r}, "
        f"{read.get('authorizationType')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
