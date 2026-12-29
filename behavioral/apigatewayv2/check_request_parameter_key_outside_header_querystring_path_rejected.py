"""request-parameter-key-outside-header-querystring-path-rejected."""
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

CHECK = "request-parameter-key-outside-header-querystring-path-rejected"
GROUP = "parameter-mapping"
SERVICES = ["apigatewayv2"]

_MARK = {"sim2real": "request-parameter-location"}

#: The backend answers with the query string that reached it.
_BACKEND_SOURCE = """
import json


def handler(event, context):
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({"query": event.get("queryStringParameters") or {}}),
    }
"""

#: ``body`` is not one of the three locations a request parameter key may name.
_BAD_KEY = "append:body.note"
_REFUSAL = (
    "Invalid mapping expression specified: Validation Result: warnings : [], errors : "
    f"[Invalid Request Actioned Parameter destination specified: {_BAD_KEY}]"
)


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


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but it succeeded: {result!r}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _fetch(ctx, url: str):
    """(status, body text) of a GET; status None when no HTTP answer came back."""
    try:
        with urllib.request.urlopen(url, timeout=15, context=_ssl_context(ctx.http_verify)) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (OSError, http.client.HTTPException):
        return None, ""


def _fetch_when_live(ctx, url: str):
    """GET until a 200; a stage or grant still coming up answers 403/404/5xx or nothing first."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    delay = 1.0
    while True:
        status, text = _fetch(ctx, url)
        if status == 200 or time.monotonic() > deadline:
            return status, text
        if status is not None and status not in (403, 404, 500, 502, 503):
            return status, text
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _query_backend(ctx) -> str:
    """The check's own backend function behind a role with no permissions; returns its ARN."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    role_name = ctx.unique_name("sim2real-agw2-paramloc-role-")[:64]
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
        zf.writestr("index.py", _BACKEND_SOURCE)
    name = ctx.unique_name("sim2real-agw2-paramloc-fn-")[:64]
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


def _integration_ids(agw, api_id: str) -> list:
    ids, token = [], None
    while True:
        page = agw.get_integrations(ApiId=api_id, **({"NextToken": token} if token else {}))
        ids.extend(i.get("IntegrationId") for i in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return sorted(ids)


def _assert_api_shape(ctx, created: dict) -> None:
    """The ApiId has its documented form and the published endpoint names that API's host."""
    api_id = created.get("ApiId", "")
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateApi answered ApiId {api_id!r}"
    endpoint = created.get("ApiEndpoint", "")
    bad = ctx.published_url_mismatch(endpoint, labels=(api_id, "execute-api", ctx.region))
    assert bad is None, f"CreateApi published ApiEndpoint {endpoint!r}: {bad}"


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A request parameter key naming a location other than header, querystring or path is refused
    with BadRequestException on create and update; the querystring neighbour is stored and served.
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-parameter-mapping.html
    """
    agw = ctx.client("apigatewayv2")
    fn_arn = _query_backend(ctx)
    assert re.fullmatch(
        rf"arn:[^:]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:sim2real-[\w-]+",
        fn_arn,
    ), f"CreateFunction answered an ARN of an unexpected form: {fn_arn!r}"
    partition = fn_arn.split(":")[1]

    backend = agw.create_api(
        Name=ctx.unique_name("sim2real-agw2-paramloc-back-"),
        ProtocolType="HTTP",
        Target=fn_arn,
        Tags=_MARK,
    )
    backend_id = backend["ApiId"]
    ctx.on_cleanup(_teardown(lambda a=backend_id: agw.delete_api(ApiId=a), "NotFoundException"))
    _assert_api_shape(ctx, backend)
    ctx.client("lambda").add_permission(
        FunctionName=fn_arn,
        StatementId=f"agw-{backend_id}",
        Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{backend_id}/*",
    )
    backend_url = ctx.stage_url(backend["ApiEndpoint"], "$default") + "/q"

    front = agw.create_api(
        Name=ctx.unique_name("sim2real-agw2-paramloc-front-"), ProtocolType="HTTP", Tags=_MARK
    )
    front_id = front["ApiId"]
    ctx.on_cleanup(_teardown(lambda a=front_id: agw.delete_api(ApiId=a), "NotFoundException"))
    _assert_api_shape(ctx, front)
    assert front_id != backend_id, "two CreateApi calls answered the same ApiId"
    note = ctx.unique_name("note-")

    def proxy(params):
        return agw.create_integration(
            ApiId=front_id,
            IntegrationType="HTTP_PROXY",
            IntegrationMethod="GET",
            IntegrationUri=backend_url,
            PayloadFormatVersion="1.0",
            RequestParameters=params,
        )

    got = _refusal(lambda: proxy({_BAD_KEY: note}))
    assert got == ("BadRequestException", _REFUSAL), (
        f"CreateIntegration with key {_BAD_KEY!r} answered {got!r}"
    )
    assert _integration_ids(agw, front_id) == [], (
        f"the refused create stored integrations: {_integration_ids(agw, front_id)!r}"
    )

    # The legal neighbour: the same action and value on the querystring location.
    good = {"append:querystring.note": note}
    integ_id = proxy(good)["IntegrationId"]
    assert re.fullmatch(r"[a-z0-9]{7}", integ_id), f"CreateIntegration answered {integ_id!r}"
    assert _integration_ids(agw, front_id) == [integ_id], (
        f"the API must hold exactly the accepted integration: {_integration_ids(agw, front_id)!r}"
    )

    got = _refusal(
        lambda: agw.update_integration(
            ApiId=front_id, IntegrationId=integ_id, RequestParameters={_BAD_KEY: note}
        )
    )
    assert got == ("BadRequestException", _REFUSAL), (
        f"UpdateIntegration adding key {_BAD_KEY!r} answered {got!r}"
    )
    stored = agw.get_integration(ApiId=front_id, IntegrationId=integ_id).get("RequestParameters")
    assert stored == good, f"the refused update must leave the mapping as it was, read {stored!r}"

    agw.create_route(ApiId=front_id, RouteKey="GET /mapped", Target=f"integrations/{integ_id}")
    agw.create_stage(ApiId=front_id, StageName="$default", AutoDeploy=True, Tags=_MARK)
    status, text = _fetch_when_live(ctx, ctx.stage_url(front["ApiEndpoint"], "$default") + "/mapped")
    assert status == 200, f"GET /mapped answered {status!r}: {text[:300]!r}"
    query = json.loads(text)["query"]
    assert query == {"note": note}, (
        f"the backend must receive exactly the appended query parameter, it saw {query!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
