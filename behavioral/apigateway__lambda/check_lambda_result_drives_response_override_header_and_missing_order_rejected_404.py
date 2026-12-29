"""lambda-result-drives-response-override-header-and-missing-order-rejected-404."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-result-drives-response-override-header-and-missing-order-rejected-404"
GROUP = "mapping-template"
SERVICES = ["apigateway", "lambda"]

_STAGE = "live"

# The function answers like an order lookup: a known id is found, the id "none" is not.
_HANDLER = (
    "def handler(event, context):\n"
    "    oid = event.get('id', '')\n"
    "    return {'orderId': oid, 'found': oid != 'none'}\n"
)

_REQUEST = "{\"id\": \"$util.escapeJavaScript($input.params('id'))\"}"

# Overrides built from the function's own answer; only X-Order-Id is declared on the method.
_RESPONSE = (
    "#set($order = $input.path('$'))\n"
    "#set($context.responseOverride.header.X-Order-Id = \"$order.orderId\")\n"
    "#set($context.responseOverride.header.X-Order-Echo = \"echo-$order.orderId\")\n"
    "#if(!$order.found)\n"
    "#set($context.responseOverride.status = 404)\n"
    "{\"message\": \"order $order.orderId not found\"}\n"
    "#else\n"
    "{\"message\": \"order $order.orderId ready\"}\n"
    "#end"
)


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_api(apigw, api_id: str) -> None:
    """DeleteRestApi is rate limited per account, so a throttled delete is retried with backoff."""
    delay = 2.0
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _reap_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete ``name`` until three consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept coming back for {budget_s}s")
            time.sleep(2.0)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str):
    """CreateFunction, retried while the new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError("unreachable")


def _signed_get(ctx, url: str):
    """(status, lower-cased headers, body text) of a GET signed for execute-api; status None when nothing answered."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    out = urllib.request.Request(url, method="GET", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(out, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return (exc.code, {k.lower(): v for k, v in exc.headers.items()},
                exc.read().decode("utf-8", "replace"))
    except OSError:
        return None, {}, ""


def _served(ctx, url: str):
    """The first answer once the new stage and its invoke grant serve the method, within budget."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(120.0, left - 60.0))
    while True:
        status, headers, body = _signed_get(ctx, url)
        if status is not None and status not in (403, 404, 500):
            return status, headers, body
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never served {url!r}: last status {status!r} {body[:200]!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A response template's $context.responseOverride turns a Lambda answer of "not found" into a
    404 and copies the function's order id into a declared and an undeclared header over the
    static mapping, while a found order keeps the 200.
    """
    apigw = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-ordovr-role-")
    fn_name = ctx.unique_name("sim2real-ordovr-fn-")

    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _create_function(lam, fn_name, role_arn)["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-ordovr-api-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _delete_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    uri = f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="order")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET",
                     authorizationType="AWS_IAM")
    apigw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="GET", type="AWS",
        integrationHttpMethod="POST", uri=uri,
        requestTemplates={"application/json": _REQUEST}, passthroughBehavior="WHEN_NO_TEMPLATES",
    )
    apigw.put_method_response(
        restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200",
        responseParameters={"method.response.header.X-Order-Id": False},
    )
    apigw.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200", selectionPattern="",
        responseParameters={"method.response.header.X-Order-Id": "'unmapped'"},
        responseTemplates={"application/json": _RESPONSE},
    )
    lam.add_permission(
        FunctionName=fn_name, StatementId="stage-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/GET/order",
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE).rstrip("/") + "/order"

    status, headers, body = _served(ctx, base + "?id=A17")
    assert status == 200, f"a found order should keep the mapped 200, got {status!r} {body[:300]!r}"
    assert json.loads(body) == {"message": "order A17 ready"}, f"found-order body was {body!r}"
    assert headers.get("x-order-id") == "A17", (
        f"the override should replace the static 'unmapped' value with the function's id; "
        f"X-Order-Id was {headers.get('x-order-id')!r}"
    )
    assert headers.get("x-order-echo") == "echo-A17", (
        f"an override header the method never declared should still be served; "
        f"X-Order-Echo was {headers.get('x-order-echo')!r}"
    )

    status, headers, body = _signed_get(ctx, base + "?id=none")
    assert (status, body.strip()) == (404, '{"message": "order none not found"}'), (
        f"a function answer of found=false should be refused 404 with the template's body, "
        f"got {status!r} {body[:300]!r}"
    )
    assert (headers.get("x-order-id"), headers.get("x-order-echo")) == ("none", "echo-none"), (
        f"the refused answer should carry the same overrides, got {headers!r}"
    )

    status, headers, body = _signed_get(ctx, base + "?id=A18")
    assert (status, headers.get("x-order-id")) == (200, "A18"), (
        f"a found order after the refusal should be served 200 with its id, got {status!r} "
        f"{headers.get('x-order-id')!r} {body[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
