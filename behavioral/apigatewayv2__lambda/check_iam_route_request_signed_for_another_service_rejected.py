"""iam-route-request-signed-for-another-service-rejected."""

from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iam-route-request-signed-for-another-service-rejected"
GROUP = "iam-authorization"
SERVICES = ["apigatewayv2", "lambda"]

_TAG = {"sim2real": "iam-route-signing-scope"}

# The backend prints the probe it was handed, so its log group says which requests reached it.
_HANDLER = """
import json


def handler(event, context):
    probe = (event.get("queryStringParameters") or {}).get("probe", "")
    print("served probe=" + probe)
    iam = ((event.get("requestContext") or {}).get("authorizer") or {}).get("iam") or {}
    return {
        "statusCode": 200,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps({"probe": probe, "accountId": iam.get("accountId")}),
    }
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_LOG_WRITE_POLICY = "log-write"


def _log_write_policy(ctx, role_arn: str) -> str:
    """The log writes a Lambda function makes, in the check's own account and Region."""
    partition = role_arn.split(":")[1]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:*",
        }],
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise if not."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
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
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _latency(observe, *, budget_s: float = 120.0, poll_s: float = 1.0):
    """``(seconds, result)`` until ``observe()`` first returns something truthy."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the positive control saw nothing in {budget_s}s")
        time.sleep(poll_s)


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0,
                poll_s: float = 1.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    window = max(floor_s, factor * latency_s)
    deadline = time.monotonic() + window
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


def _zip_handler() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the backend, retrying only while the new role is not yet assumable by Lambda."""
    attempt = 0
    while True:
        try:
            fn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip_handler()}, Timeout=10, Tags=_TAG,
            )
            return fn["FunctionArn"]
        except ClientError as exc:
            attempt += 1
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt >= 10:
                raise
            time.sleep(min(2 ** attempt, 15))


def _delete_role(iam, role: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_LOG_WRITE_POLICY),
              "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _signed_get(ctx, url: str, service: str):
    """GET ``url`` signed with the caller's credentials for ``service`` in the check's Region."""
    creds = ctx.client("sts")._request_signer._credentials
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, service, ctx.region).add_auth(req)
    resp = requests.get(url, headers=dict(req.headers.items()), timeout=30,
                        verify=ctx.http_verify)
    return resp.status_code, resp.text


def _served(logs, group: str, probe: str) -> list:
    """The backend log lines naming ``probe``; an absent log group reads as none."""
    try:
        events = logs.filter_log_events(
            logGroupName=group, filterPattern=f'"served probe={probe}"'
        )["events"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return []
    return [e["message"].strip() for e in events if f"served probe={probe}" in e["message"]]


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An AWS_IAM route refuses a request whose SigV4 credential is scoped to another service
    with 403 Forbidden, never reaching the backend; the identical request signed for
    execute-api is served with the caller's account in the IAM authorizer context.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    agw = ctx.client("apigatewayv2")

    role = ctx.unique_name("sim2real-behav-sigscope-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _delete_role(iam, r))
    iam.put_role_policy(RoleName=role, PolicyName=_LOG_WRITE_POLICY,
                        PolicyDocument=_log_write_policy(ctx, role_arn))

    fn_name = ctx.unique_name("sim2real-behav-sigscope-fn-")
    group = f"/aws/lambda/{fn_name}"
    ctx.on_cleanup(lambda g=group: _reap_log_group(logs, g))
    fn_arn = _create_function(lam, fn_name, role_arn)
    ctx.on_cleanup(_teardown(lambda n=fn_name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )

    api = agw.create_api(Name=ctx.unique_name("sim2real-behav-sigscope-api-"),
                         ProtocolType="HTTP", Tags=_TAG)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda a=api_id: agw.delete_api(ApiId=a), "NotFoundException"))
    integ = agw.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY",
                                   IntegrationUri=fn_arn, PayloadFormatVersion="2.0")
    route = agw.create_route(ApiId=api_id, RouteKey="GET /orders", AuthorizationType="AWS_IAM",
                             Target=f"integrations/{integ['IntegrationId']}")
    assert route["AuthorizationType"] == "AWS_IAM", (
        f"route authorization type is {route['AuthorizationType']!r}, expected 'AWS_IAM'"
    )
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=_TAG)
    partition = role_arn.split(":")[1]
    lam.add_permission(
        FunctionName=fn_name, StatementId="http-api-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/*/orders",
    )

    base = f"{ctx.stage_url(api['ApiEndpoint'], '$default')}/orders"

    # The auto-deployed stage and the new invoke permission take effect asynchronously.
    warm = f"{base}?probe=warm-{uuid.uuid4().hex[:12]}"
    deadline = time.monotonic() + 120
    status, text = _signed_get(ctx, warm, "execute-api")
    while status != 200 and time.monotonic() < deadline:
        time.sleep(3)
        status, text = _signed_get(ctx, warm, "execute-api")
    assert status == 200, f"a request signed for execute-api never succeeded: {status} {text[:200]!r}"

    control_probe = f"ctl-{uuid.uuid4().hex[:12]}"
    status, text = _signed_get(ctx, f"{base}?probe={control_probe}", "execute-api")
    assert status == 200, f"the control request answered {status} {text[:200]!r}, expected 200"
    assert json.loads(text) == {"probe": control_probe, "accountId": ctx.account}, (
        f"the backend saw {text[:300]!r}; expected its probe and the caller's account id"
    )
    latency, _ = _latency(lambda: _served(logs, group, control_probe))

    refused_probe = f"neg-{uuid.uuid4().hex[:12]}"
    refused_url = f"{base}?probe={refused_probe}"
    status, text = _signed_get(ctx, refused_url, "lambda")
    assert status == 403, f"a request signed for the lambda service answered {status} {text[:300]!r}"
    assert json.loads(text) == {"message": "Forbidden"}, f"the refusal body was {text[:300]!r}"

    seen = _absent_for(lambda: _served(logs, group, refused_probe), latency)
    assert seen == [], f"the refused request reached the backend: {seen!r}"

    status, text = _signed_get(ctx, refused_url, "execute-api")
    assert status == 200, f"the same request signed for execute-api answered {status} {text[:300]!r}"
    assert json.loads(text) == {"probe": refused_probe, "accountId": ctx.account}, (
        f"the re-signed request reached the backend as {text[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
