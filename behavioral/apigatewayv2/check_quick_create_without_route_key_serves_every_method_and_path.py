"""quick-create-without-route-key-serves-every-method-and-path."""
from __future__ import annotations

import http.client
import io
import json
import re
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "quick-create-without-route-key-serves-every-method-and-path"
GROUP = "routing"
SERVICES = ["apigatewayv2"]

_MARK = {"sim2real": "quick-create-catch-all"}

#: Answers with what reached it, so the client sees which route and request arrived.
_ECHO_SOURCE = """
import json


def handler(event, context):
    http = (event.get("requestContext") or {}).get("http") or {}
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps(
            {
                "routeKey": event.get("routeKey"),
                "method": http.get("method"),
                "rawPath": event.get("rawPath"),
                "rawQueryString": event.get("rawQueryString"),
            }
        ),
    }
"""

#: (method, path, query) sent to the API created with no RouteKey.
_REQUESTS = [
    ("GET", "/", ""),
    ("POST", "/orders/42", "expand=items"),
    ("DELETE", "/a/b/c", ""),
    ("PATCH", "/only", "v=2"),
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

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


def _send(ctx, url: str, method: str):
    """(status, body text); status None when no HTTP answer came back."""
    data = b"{}" if method in ("POST", "PATCH") else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("content-type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_context(ctx.http_verify)) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (OSError, http.client.HTTPException):
        return None, ""


def _until_served(ctx, url: str, method: str, want: int):
    """Resend until the stage answers ``want``; a new stage or grant answers 404/403/500 first."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    delay = 1.0
    while True:
        status, text = _send(ctx, url, method)
        if status == want or time.monotonic() > deadline:
            return status, text
        if status is not None and status not in (403, 404, 500, 502, 503):
            return status, text
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _echo_function(ctx) -> str:
    """The check's own echo function behind a role with no permissions; returns its ARN."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    role_name = ctx.unique_name("sim2real-agw2-qc-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _MARK["sim2real"]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _ECHO_SOURCE)
    name = ctx.unique_name("sim2real-agw2-qc-fn-")[:64]
    attempt = 0
    while True:
        attempt += 1
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": buf.getvalue()},
                Tags=_MARK,
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is refused until it reaches Lambda; that is the only code retried.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt >= 10:
                raise
            time.sleep(min(2.0 * attempt, 10.0))
    ctx.on_cleanup(
        _teardown(lambda n=name: lam.delete_function(FunctionName=n), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _grant(ctx, fn_arn: str, api_id: str) -> None:
    """Let this one API, and no other, invoke the function."""
    partition = fn_arn.split(":")[1]
    ctx.client("lambda").add_permission(
        FunctionName=fn_arn,
        StatementId=f"agw-{api_id}",
        Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*",
    )


def _route_keys(agw, api_id: str) -> list:
    keys, token = [], None
    while True:
        page = agw.get_routes(ApiId=api_id, **({"NextToken": token} if token else {}))
        keys.extend(r.get("RouteKey") for r in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return sorted(keys)


def _assert_api_shape(ctx, created: dict) -> None:
    """The ApiId has its documented form and the published endpoint names that API's host."""
    api_id = created.get("ApiId", "")
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateApi answered ApiId {api_id!r}"
    endpoint = created.get("ApiEndpoint", "")
    bad = ctx.published_url_mismatch(endpoint, labels=(api_id, "execute-api", ctx.region))
    assert bad is None, f"CreateApi published ApiEndpoint {endpoint!r}: {bad}"


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:representation",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """Quick create with no RouteKey makes one $default route that catches every method and path,
    while quick create with a RouteKey serves only that route and answers 404 Not Found elsewhere.
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-develop-routes.html
    """
    agw = ctx.client("apigatewayv2")
    fn_arn = _echo_function(ctx)
    assert re.fullmatch(
        rf"arn:[^:]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:sim2real-[\w-]+",
        fn_arn,
    ), f"CreateFunction answered an ARN of an unexpected form: {fn_arn!r}"

    open_api = agw.create_api(
        Name=ctx.unique_name("sim2real-agw2-qc-open-"), ProtocolType="HTTP", Target=fn_arn, Tags=_MARK
    )
    open_id = open_api["ApiId"]
    ctx.on_cleanup(_teardown(lambda a=open_id: agw.delete_api(ApiId=a), "NotFoundException"))
    _assert_api_shape(ctx, open_api)
    keyed_api = agw.create_api(
        Name=ctx.unique_name("sim2real-agw2-qc-keyed-"),
        ProtocolType="HTTP",
        Target=fn_arn,
        RouteKey="GET /only",
        Tags=_MARK,
    )
    keyed_id = keyed_api["ApiId"]
    ctx.on_cleanup(_teardown(lambda a=keyed_id: agw.delete_api(ApiId=a), "NotFoundException"))
    _assert_api_shape(ctx, keyed_api)
    assert keyed_id != open_id, "two CreateApi calls answered the same ApiId"
    _grant(ctx, fn_arn, open_id)
    _grant(ctx, fn_arn, keyed_id)

    assert _route_keys(agw, open_id) == ["$default"], (
        f"quick create without a RouteKey must hold one $default route: {_route_keys(agw, open_id)!r}"
    )
    assert _route_keys(agw, keyed_id) == ["GET /only"], (
        f"quick create with a RouteKey must hold that route alone: {_route_keys(agw, keyed_id)!r}"
    )

    open_base = ctx.stage_url(open_api["ApiEndpoint"], "$default")
    keyed_base = ctx.stage_url(keyed_api["ApiEndpoint"], "$default")

    # The keyed API serves its own route: the control that the function and grant work.
    status, text = _until_served(ctx, keyed_base + "/only", "GET", 200)
    assert status == 200, f"GET /only on the keyed API answered {status!r}: {text[:300]!r}"
    seen = json.loads(text)
    assert (seen.get("routeKey"), seen.get("method"), seen.get("rawPath")) == (
        "GET /only",
        "GET",
        "/only",
    ), f"the keyed API must deliver its own route as sent, the function saw {seen!r}"

    # Every method and path on the API with no RouteKey reaches the function through $default.
    for method, path, query in _REQUESTS:
        url = open_base + path + (f"?{query}" if query else "")
        status, text = _until_served(ctx, url, method, 200)
        assert status == 200, f"{method} {path} on the catch-all API answered {status!r}: {text[:300]!r}"
        seen = json.loads(text)
        assert (seen.get("routeKey"), seen.get("method"), seen.get("rawPath")) == (
            "$default",
            method,
            path,
        ), f"{method} {path} must arrive through $default as sent, the function saw {seen!r}"
        assert (seen.get("rawQueryString") or "") == query, (
            f"{method} {path} must keep its query {query!r}, the function saw "
            f"{seen.get('rawQueryString')!r}"
        )

    # The keyed API has no catch-all: another method or path matches no route.
    for method, path in (("PATCH", "/only"), ("GET", "/orders/42")):
        status, text = _send(ctx, keyed_base + path, method)
        assert (status, text) == (404, '{"message":"Not Found"}'), (
            f"{method} {path} on the keyed API must match no route, got {status!r}: {text[:300]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
