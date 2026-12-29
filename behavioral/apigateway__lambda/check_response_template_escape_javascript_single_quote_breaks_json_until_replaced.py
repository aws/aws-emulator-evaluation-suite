"""response-template-escape-javascript-single-quote-breaks-json-until-replaced."""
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

CHECK = "response-template-escape-javascript-single-quote-breaks-json-until-replaced"
GROUP = "mapping-template"
SERVICES = ["apigateway", "lambda"]

_STAGE = "live"

# The function's answer holds every character class escapeJavaScript rewrites.
_NOTE = "it's \"quoted\" a/b c:\\d\ttab\nline café ✓"
_HANDLER = "def handler(event, context):\n    return {'note': %r}\n" % _NOTE

_AS_IS = "{\"note\": \"$util.escapeJavaScript($input.path('$.note'))\"}"
# The documented repair turns the escaped single quote back into a plain one.
_REPAIRED = (
    "{\"note\": \"$util.escapeJavaScript($input.path('$.note')).replaceAll(\"\\\\'\",\"'\")\"}"
)


def _js_escape(text: str) -> str:
    """JavaScript string escaping: quotes, backslash and slash, named controls, \\uXXXX past ASCII."""
    named = {"'": "\\'", '"': '\\"', "\\": "\\\\", "/": "\\/", "\b": "\\b",
             "\n": "\\n", "\t": "\\t", "\f": "\\f", "\r": "\\r"}
    out = []
    for ch in text:
        if ch in named:
            out.append(named[ch])
        elif ord(ch) < 32 or ord(ch) > 126:
            out.append("\\u%04X" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)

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
    """(status, body text) of a GET signed for execute-api; status None when nothing answered."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    out = urllib.request.Request(url, method="GET", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(out, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError:
        return None, ""


def _served(ctx, url: str):
    """The first answer once the new stage and its invoke grant serve the method, within budget."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(120.0, left - 60.0))
    while True:
        status, body = _signed_get(ctx, url)
        if status is not None and status not in (403, 404, 500):
            return status, body
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never served {url!r}: last status {status!r} {body[:200]!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.escapeJavaScript on a Lambda answer in a response template writes ' as \\', which no
    JSON parser accepts, while replaceAll of that escape back to ' yields JSON that parses to the
    function's exact text.
    """
    apigw = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-jsesc-role-")
    fn_name = ctx.unique_name("sim2real-jsesc-fn-")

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
        name=ctx.unique_name("sim2real-jsesc-api-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _delete_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    uri = f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"
    for part, template in (("as-is", _AS_IS), ("repaired", _REPAIRED)):
        res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart=part)["id"]
        apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET",
                         authorizationType="AWS_IAM")
        apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="AWS",
                              integrationHttpMethod="POST", uri=uri)
        apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                                  statusCode="200")
        apigw.put_integration_response(
            restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200",
            selectionPattern="", responseTemplates={"application/json": template},
        )
    lam.add_permission(
        FunctionName=fn_name, StatementId="stage-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/GET/*",
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE).rstrip("/")

    escaped = _js_escape(_NOTE)
    status, body = _served(ctx, base + "/as-is")
    assert status == 200, f"the as-is template should be served 200, got {status!r} {body[:300]!r}"
    assert body == '{"note": "' + escaped + '"}', (
        f"escapeJavaScript should render {escaped!r}, the body was {body!r}"
    )
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        parsed = None
    assert parsed is None, f"a body holding \\' should not parse as JSON, it parsed to {parsed!r}"

    status, body = _signed_get(ctx, base + "/repaired")
    assert status == 200, f"the repaired template should be served 200, got {status!r} {body[:300]!r}"
    assert body == '{"note": "' + escaped.replace("\\'", "'") + '"}', (
        f"only the escaped single quote should change back, the body was {body!r}"
    )
    assert json.loads(body) == {"note": _NOTE}, (
        f"the repaired body should parse to the function's exact note, got {json.loads(body)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
