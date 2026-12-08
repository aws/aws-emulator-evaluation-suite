"""lambda-proxy-object-body-or-unknown-key-gets-502-while-numeric-header-passes."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-proxy-object-body-or-unknown-key-gets-502-while-numeric-header-passes"
GROUP = "lambda-proxy"
SERVICES = ["apigateway", "lambda"]

# One function answers a different reply shape per path; only /ok follows the output format.
_HANDLER = r'''
import json

SHAPES = {
    "/ok": {"statusCode": 200, "headers": {"x-shape": "ok"}, "body": "well-formed"},
    "/object-body": {"statusCode": 200, "body": {"nested": True}},
    "/number-header": {"statusCode": 200, "headers": {"x-count": 5}, "body": "numbered"},
    "/extra-key": {"statusCode": 200, "body": "extra", "unexpected": "field"},
    "/base64": {"statusCode": 200, "isBase64Encoded": True, "body": "c2hhcGUtYnl0ZXM="},
}


def handler(event, context):
    return SHAPES[event["path"]]
'''

_PATHS = ("ok", "object-body", "number-header", "extra-key", "base64")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_api(apigw, api_id: str) -> None:
    """DeleteRestApi is rate limited per account; back off a bounded number of times."""
    for attempt in range(7):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 6:
                raise
            time.sleep(2 * 2**attempt)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("shapes.py", source)
    return buf.getvalue()


def _function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the function, retrying only while the new role is not yet assumable."""
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="shapes.handler",
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 10))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return lam.get_function_configuration(FunctionName=name)["FunctionArn"]


def _get(url: str, verify):
    resp = requests.get(url, timeout=20, verify=verify)
    return resp.status_code, resp.headers, resp.content


def _until_ok(url: str, verify, budget_s: float = 150.0):
    deadline = time.monotonic() + budget_s
    while True:
        try:
            got = _get(url, verify)
        except requests.ConnectionError as exc:  # a new stage host can take a moment to resolve
            got = (None, {}, repr(exc).encode())
        if got[0] == 200:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {url} never served 200; last {got[0]} {got[2][:200]!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A Lambda proxy reply whose body is an object or that adds an unknown key gets 502, while a
    numeric header value and an encoded body with no binary media type pass through as text.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/set-up-lambda-proxy-integrations.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    apigw = ctx.client("apigateway")

    role = ctx.unique_name("sim2real-behav-shapes-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    fn = ctx.unique_name("sim2real-behav-shapes-")
    fn_arn = _function(ctx, lam, fn, role_arn)

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-behav-shapes-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    uri = f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"
    for part in _PATHS:
        res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart=part)["id"]
        apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET",
                         authorizationType="NONE")
        apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET",
                              type="AWS_PROXY", integrationHttpMethod="POST", uri=uri)
    lam.add_permission(
        FunctionName=fn, StatementId="stage-get-shapes", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/GET/*",
    )
    apigw.create_deployment(restApiId=api_id, stageName="shapes")
    base = ctx.rest_api_url(api_id, "shapes")

    status, headers, body = _until_ok(f"{base}/ok", ctx.http_verify)
    assert (body, headers.get("x-shape")) == (b"well-formed", "ok"), (
        f"the well-formed reply came back as {body[:200]!r} with x-shape {headers.get('x-shape')!r}"
    )

    answers = {}
    for part in ("object-body", "number-header", "extra-key", "base64"):
        status, headers, body = _get(f"{base}/{part}", ctx.http_verify)
        answers[part] = (status, headers.get("x-amzn-ErrorType"), headers.get("x-count"), body)
    refused = (502, "InternalServerErrorException", None, b'{"message": "Internal server error"}')
    want = {
        "object-body": refused,
        "extra-key": refused,
        # A number is accepted as a header value and sent as its decimal text.
        "number-header": (200, None, "5", b"numbered"),
        # With no binary media type the encoded body is sent as the text the function returned.
        "base64": (200, None, None, b"c2hhcGUtYnl0ZXM="),
    }
    assert answers == want, f"the reply shapes answered {answers!r}, expected {want!r}"

    again = _get(f"{base}/ok", ctx.http_verify)
    assert (again[0], again[2]) == (200, b"well-formed"), (
        f"after the malformed replies the well-formed route answered {again[0]} {again[2][:200]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
