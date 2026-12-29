"""http-api-request-mapping-joins-repeated-header-and-query-values-with-commas."""
from __future__ import annotations

import http.client
import io
import json
import ssl
import time
import zipfile
from urllib.parse import urlsplit

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-request-mapping-joins-repeated-header-and-query-values-with-commas"
GROUP = "parameter-mapping"
SERVICES = ["apigatewayv2"]

_TAG = {"sim2real": "request-mapping-commas"}

# Reflects what the gateway handed the function under payload format 1.0.
_REFLECT = """
import json


def handler(event, context):
    seen = {
        "headers": event.get("headers") or {},
        "multiValueHeaders": event.get("multiValueHeaders") or {},
        "queryStringParameters": event.get("queryStringParameters") or {},
        "multiValueQueryStringParameters": event.get("multiValueQueryStringParameters") or {},
    }
    return {"statusCode": 200, "headers": {"content-type": "application/json"},
            "body": json.dumps(seen)}
"""

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("reflect.py", source)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the reflecting function, retrying while the new role is not yet assumable."""
    delay = 1.0
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="reflect.handler", Code={"ZipFile": _zip(_REFLECT)},
                Timeout=10, MemorySize=128, Tags=_TAG,
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(delay)  # IAM role propagation exposes no condition to poll
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _signed_get(ctx, url: str, repeated: list[tuple[str, str]]):
    """(status, body) of one SigV4-signed GET; ``repeated`` headers are sent as separate lines.

    The repeated lines are left out of the signature, so the gateway receives each one as sent.
    """
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    parts = urlsplit(url)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(parts.netloc, timeout=20,
                                           context=_ssl_context(ctx.http_verify))
    else:
        conn = http.client.HTTPConnection(parts.netloc, timeout=20)
    try:
        conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", parts.netloc)
        for key, value in req.headers.items():
            if key.lower() != "host":
                conn.putheader(key, value)
        for key, value in repeated:
            conn.putheader(key, value)
        conn.endheaders()
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", "replace")
    finally:
        conn.close()


def _get_until_served(ctx, url: str, repeated: list[tuple[str, str]]):
    """GET until the route answers 200: auto-deploy and the invoke permission take a moment."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    last = (None, "")
    while True:
        try:
            last = _signed_get(ctx, url, repeated)
        except (OSError, http.client.HTTPException) as exc:
            last = (None, repr(exc))
        if last[0] == 200:
            return json.loads(last[1])
        if last[0] not in (None, 403, 404, 500, 503) or time.monotonic() > deadline:
            raise AssertionError(f"GET {url} answered {last[0]!r}: {last[1][:300]!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A request mapping from a header or query parameter sent twice delivers one comma-joined value,
    while payload format 1.0's own fields keep the repeated values apart.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-parameter-mapping.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    agw = ctx.client("apigatewayv2")

    role_name = ctx.unique_name("sim2real-rmc-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-rmc-fn-")
    fn_arn = _create_function(lam, fn_name, role_arn)
    ctx.on_cleanup(_teardown(lambda n=fn_name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api = agw.create_api(Name=ctx.unique_name("sim2real-rmc-api-"), ProtocolType="HTTP", Tags=_TAG)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda a=api_id: agw.delete_api(ApiId=a), "NotFoundException"))

    mapping = {
        "append:header.x-joined": "$request.header.x-multi",
        "append:querystring.joined": "$request.querystring.q",
    }
    integration_id = agw.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=fn_arn,
        PayloadFormatVersion="1.0", RequestParameters=mapping,
    )["IntegrationId"]
    agw.create_route(ApiId=api_id, RouteKey="GET /reflect", AuthorizationType="AWS_IAM",
                     Target=f"integrations/{integration_id}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    lam.add_permission(
        FunctionName=fn_name, StatementId="gateway-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/*/reflect",
    )

    stored = agw.get_integration(ApiId=api_id, IntegrationId=integration_id)
    assert stored.get("RequestParameters") == mapping, (
        f"GetIntegration read the request mapping back as {stored.get('RequestParameters')!r}")

    base = ctx.stage_url(api["ApiEndpoint"], "$default")

    # Control: one value of each passes through the mapping unchanged.
    single = _get_until_served(ctx, f"{base}/reflect?q=solo", [("x-multi", "solo")])
    assert single["headers"].get("x-joined") == "solo", (
        f"a single x-multi value mapped to x-joined={single['headers'].get('x-joined')!r}")
    assert single["queryStringParameters"].get("joined") == "solo", (
        f"a single q value mapped to joined={single['queryStringParameters'].get('joined')!r}")

    seen = _get_until_served(ctx, f"{base}/reflect?q=alpha&q=beta",
                             [("x-multi", "one"), ("x-multi", "two")])
    headers, multi_headers = seen["headers"], seen["multiValueHeaders"]
    query, multi_query = seen["queryStringParameters"], seen["multiValueQueryStringParameters"]

    assert multi_headers.get("x-multi") == ["one", "two"], (
        f"multiValueHeaders kept x-multi as {multi_headers.get('x-multi')!r}, not both lines in order")
    assert headers.get("x-multi") == "two", (
        f"headers kept x-multi as {headers.get('x-multi')!r}; payload 1.0 keeps the last value")
    assert headers.get("x-joined") == "one,two", (
        f"the header mapped from a repeated x-multi arrived as {headers.get('x-joined')!r}, "
        f"not the comma-joined 'one,two'")
    assert multi_headers.get("x-joined") == ["one,two"], (
        f"the mapped header must arrive as one joined value, got {multi_headers.get('x-joined')!r}")

    assert multi_query.get("q") == ["alpha", "beta"], (
        f"multiValueQueryStringParameters kept q as {multi_query.get('q')!r}")
    assert query.get("joined") == "alpha,beta", (
        f"the query parameter mapped from a repeated q arrived as {query.get('joined')!r}, "
        f"not the comma-joined 'alpha,beta'")
    assert multi_query.get("joined") == ["alpha,beta"], (
        f"the mapped query parameter must arrive as one joined value, got "
        f"{multi_query.get('joined')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
