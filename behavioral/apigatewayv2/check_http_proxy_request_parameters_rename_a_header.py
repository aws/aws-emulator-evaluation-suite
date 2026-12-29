"""http-proxy-request-parameters-rename-a-header."""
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

CHECK = "http-proxy-request-parameters-rename-a-header"
GROUP = "parameter-mapping"
SERVICES = ["apigatewayv2"]

_MARK = {"sim2real": "http-proxy-header-rename"}

#: The backend answers with the headers that reached it, the only place a request mapping shows.
_BACKEND_SOURCE = """
import json


def handler(event, context):
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({"headers": event.get("headers") or {}}),
    }
"""

_OLD = "x-sim2real-legacy-tag"
_NEW = "x-sim2real-current-tag"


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


def _get(ctx, url: str, headers: dict):
    """(status, body text) of a GET; status None when no HTTP answer came back."""
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_context(ctx.http_verify)) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (OSError, http.client.HTTPException):
        return None, ""


def _until_ok(ctx, url: str, headers: dict):
    """GET until a 200; a stage or grant still coming up answers 403/404/5xx or nothing first."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    delay = 1.0
    while True:
        status, text = _get(ctx, url, headers)
        if status == 200 or time.monotonic() > deadline:
            return status, text
        if status is not None and status not in (403, 404, 500, 502, 503):
            return status, text
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _backend_function(ctx) -> str:
    """The check's own backend function behind a role with no permissions; returns its ARN."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    role_name = ctx.unique_name("sim2real-agw2-rename-role-")[:64]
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
    name = ctx.unique_name("sim2real-agw2-rename-fn-")[:64]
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


def _assert_api_shape(ctx, created: dict) -> None:
    """The ApiId has its documented form and the published endpoint names that API's host."""
    api_id = created.get("ApiId", "")
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateApi answered ApiId {api_id!r}"
    endpoint = created.get("ApiEndpoint", "")
    bad = ctx.published_url_mismatch(endpoint, labels=(api_id, "execute-api", ctx.region))
    assert bad is None, f"CreateApi published ApiEndpoint {endpoint!r}: {bad}"


@tags(
    "axis:happy-path",
    "cap:c7",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An HTTP_PROXY integration mapping append:header.<new> to $request.header.<old> and removing
    <old> delivers the client's value under the new name only; an unmapped twin forwards it as sent.
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-parameter-mapping.html
    """
    agw = ctx.client("apigatewayv2")
    fn_arn = _backend_function(ctx)
    assert re.fullmatch(
        rf"arn:[^:]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:sim2real-[\w-]+",
        fn_arn,
    ), f"CreateFunction answered an ARN of an unexpected form: {fn_arn!r}"
    partition = fn_arn.split(":")[1]

    backend = agw.create_api(
        Name=ctx.unique_name("sim2real-agw2-rename-back-"), ProtocolType="HTTP", Target=fn_arn, Tags=_MARK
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
    backend_url = ctx.stage_url(backend["ApiEndpoint"], "$default") + "/seen"

    front = agw.create_api(
        Name=ctx.unique_name("sim2real-agw2-rename-front-"), ProtocolType="HTTP", Tags=_MARK
    )
    front_id = front["ApiId"]
    ctx.on_cleanup(_teardown(lambda a=front_id: agw.delete_api(ApiId=a), "NotFoundException"))
    _assert_api_shape(ctx, front)
    assert front_id != backend_id, "two CreateApi calls answered the same ApiId"
    mapping = {f"append:header.{_NEW}": f"$request.header.{_OLD}", f"remove:header.{_OLD}": "''"}
    renamed = agw.create_integration(
        ApiId=front_id,
        IntegrationType="HTTP_PROXY",
        IntegrationMethod="GET",
        IntegrationUri=backend_url,
        PayloadFormatVersion="1.0",
        RequestParameters=mapping,
    )["IntegrationId"]
    plain = agw.create_integration(
        ApiId=front_id,
        IntegrationType="HTTP_PROXY",
        IntegrationMethod="GET",
        IntegrationUri=backend_url,
        PayloadFormatVersion="1.0",
    )["IntegrationId"]
    for integ_id in (renamed, plain):
        assert re.fullmatch(r"[a-z0-9]{7}", integ_id), f"CreateIntegration answered {integ_id!r}"
    assert renamed != plain, "two CreateIntegration calls answered the same IntegrationId"
    agw.create_route(ApiId=front_id, RouteKey="GET /renamed", Target=f"integrations/{renamed}")
    agw.create_route(ApiId=front_id, RouteKey="GET /plain", Target=f"integrations/{plain}")
    agw.create_stage(ApiId=front_id, StageName="$default", AutoDeploy=True, Tags=_MARK)

    stored = agw.get_integration(ApiId=front_id, IntegrationId=renamed).get("RequestParameters")
    assert stored == mapping, f"GetIntegration must read the mapping as sent, got {stored!r}"

    # A value of this run only, sent under a mixed-case name: header names are case-insensitive.
    tag_value = ctx.unique_name("tag-")
    client_headers = {"X-Sim2Real-Legacy-Tag": tag_value}
    front_base = ctx.stage_url(front["ApiEndpoint"], "$default")

    status, text = _until_ok(ctx, front_base + "/plain", client_headers)
    assert status == 200, f"GET /plain answered {status!r}: {text[:300]!r}"
    seen = {k.lower(): v for k, v in json.loads(text)["headers"].items()}
    assert (seen.get(_OLD), seen.get(_NEW)) == (tag_value, None), (
        f"the unmapped route must forward {_OLD} as sent and add nothing; the backend saw "
        f"{_OLD}={seen.get(_OLD)!r}, {_NEW}={seen.get(_NEW)!r}"
    )

    status, text = _until_ok(ctx, front_base + "/renamed", client_headers)
    assert status == 200, f"GET /renamed answered {status!r}: {text[:300]!r}"
    seen = {k.lower(): v for k, v in json.loads(text)["headers"].items()}
    assert seen.get(_NEW) == tag_value, (
        f"the mapped route must deliver the client's value under {_NEW}; the backend saw "
        f"{seen.get(_NEW)!r}"
    )
    assert _OLD not in seen, (
        f"the mapped route must remove {_OLD}; the backend still saw {seen.get(_OLD)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
