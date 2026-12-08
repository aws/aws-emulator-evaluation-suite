"""cached-request-authorizer-missing-identity-source-rejected-401."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cached-request-authorizer-missing-identity-source-rejected-401"
GROUP = "authorizers"
SERVICES = ["apigateway", "lambda"]

_TAG = {"sim2real": CHECK}
_HEADER = "X-Caller"
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

# Each run prints one marker line naming the resource and the request it authorized, so the log
# group shows which requests reached the function.
_MARKER = "AUTHORIZER-RUN "
_SOURCE = """
import json


def handler(event, context):
    seen = {"path": event["requestContext"]["resourcePath"],
            "requestId": event["requestContext"]["requestId"]}
    print("AUTHORIZER-RUN " + json.dumps(seen, sort_keys=True))
    api = event["methodArn"].split("/")[0]
    return {
        "principalId": "caller",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Action": "execute-api:Invoke", "Effect": "Allow",
                           "Resource": api + "/*"}],
        },
        "context": {"decidedFor": event["requestContext"]["requestId"]},
    }
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the authorizer function, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _zip(_SOURCE)}, Timeout=10, Tags=_TAG,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _authorized_get(api, rest_id: str, parent: str, part: str, authorizer_id: str) -> None:
    """A GET resource behind ``authorizer_id`` whose MOCK reply reports the authorizer context."""
    rid = api.create_resource(restApiId=rest_id, parentId=parent, pathPart=part)["id"]
    api.put_method(restApiId=rest_id, resourceId=rid, httpMethod="GET",
                   authorizationType="CUSTOM", authorizerId=authorizer_id)
    api.put_integration(restApiId=rest_id, resourceId=rid, httpMethod="GET", type="MOCK",
                        requestTemplates={"application/json": '{"statusCode": 200}'})
    api.put_method_response(restApiId=rest_id, resourceId=rid, httpMethod="GET",
                            statusCode="200")
    api.put_integration_response(
        restApiId=rest_id, resourceId=rid, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": (
            '{"decidedFor": "$context.authorizer.decidedFor", "requestId": "$context.requestId"}'
        )},
    )


def _get(ctx, url: str, headers: dict) -> tuple[int, str, str]:
    """(status, body, the stage's request id header) of one GET."""
    resp = requests.get(url, headers=headers, timeout=30, verify=ctx.http_verify)
    return resp.status_code, resp.text, resp.headers.get("x-amzn-RequestId", "")


def _logged_runs(logs, group: str) -> list[tuple[str, str]]:
    """Every (resource path, request id) the authorizer function logged a run for."""
    runs, token = [], None
    while True:
        kwargs = {"logGroupName": group, "filterPattern": f'"{_MARKER.strip()}"'}
        if token:
            kwargs["nextToken"] = token
        try:
            page = logs.filter_log_events(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return runs
            raise
        for event in page["events"]:
            line = event["message"].strip()
            if line.startswith(_MARKER):
                seen = json.loads(line[len(_MARKER):])
                runs.append((seen["path"], seen["requestId"]))
        token = page.get("nextToken")
        if not token:
            return runs


# depends:aws-managed-policy:AWSLambdaBasicExecutionRole — the authorizer's log lines are its run count.
@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With caching on, a REQUEST authorizer answers a request missing its identity source with 401
    and never runs its function; an uncached twin with no identity source passes the same request
    to its function, and the cached one runs once the header is sent.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_CreateAuthorizer.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    api = ctx.client("apigateway")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-xsvc-misr-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_BASIC),
                             "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-misf-")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    fn_arn = _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    rest_id = api.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-misa-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAG,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: api.delete_rest_api(restApiId=rest_id), "NotFoundException"))

    lam.add_permission(
        FunctionName=fn, StatementId="apigw-authorizers", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{rest_id}/authorizers/*",
    )
    uri = (f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
           f"{fn_arn}/invocations")
    cached = api.create_authorizer(
        restApiId=rest_id, name="cached", type="REQUEST", authorizerUri=uri,
        identitySource=f"method.request.header.{_HEADER}", authorizerResultTtlInSeconds=300,
    )
    # Caching off: no identity source is required, so none is declared.
    uncached = api.create_authorizer(
        restApiId=rest_id, name="uncached", type="REQUEST", authorizerUri=uri,
        authorizerResultTtlInSeconds=0,
    )
    assert "identitySource" not in uncached, (
        f"the uncached authorizer was stored with identitySource {uncached.get('identitySource')!r}"
    )

    root = next(r["id"] for r in api.get_resources(restApiId=rest_id)["items"] if r["path"] == "/")
    _authorized_get(api, rest_id, root, "guarded", cached["id"])
    _authorized_get(api, rest_id, root, "open", uncached["id"])
    api.create_deployment(restApiId=rest_id, stageName="probe")
    base = ctx.api_url(rest_id, "probe")

    def admitted(path: str, headers: dict, answer=None) -> str:
        """The request id of a GET the authorizer admitted, decided by that request's own run."""
        status, body, header_id = answer or _get(ctx, f"{base}{path}", headers)
        assert status == 200, f"GET {path} with headers {sorted(headers)} answered {status}: {body!r}"
        reply = json.loads(body)
        assert isinstance(reply["requestId"], str) and reply["requestId"], (
            f"GET {path} named no request id: {reply!r}"
        )
        # The id header is the request's context id, so a refused reply's header names it too.
        assert header_id == reply["requestId"], (
            f"GET {path}: the x-amzn-RequestId header differs from the context request id"
        )
        assert reply["decidedFor"] == reply["requestId"], (
            f"GET {path} must be decided by its own authorizer run; reply {reply!r}"
        )
        return reply["requestId"]

    # Positive control first: a header-less request reaches the uncached authorizer's function.
    last = None
    for _ in range(10):
        last = _get(ctx, f"{base}/open", {})
        if last[0] == 200:
            break
        time.sleep(2)
    assert last[0] == 200, f"the uncached authorizer never admitted a header-less GET: {last[:2]!r}"
    open_before = admitted("/open", {}, last)

    # The one break: the cached authorizer's identity header is absent.
    status, body, refused_id = _get(ctx, f"{base}/guarded", {})
    assert (status, json.loads(body)) == (401, {"message": "Unauthorized"}), (
        f"a request missing the cached authorizer's identity source answered {status}: {body!r}"
    )
    assert refused_id, "the 401 reply carried no x-amzn-RequestId header"

    # Restored: the same request with the header is admitted by a fresh authorizer run, and the
    # header-less twin still reaches the function after the refusal.
    guarded = admitted("/guarded", {_HEADER: "present"})
    open_after = admitted("/open", {})

    # Every admitted request's run is logged under its own id; the refused one has no line at all.
    expected = {("/open", open_before), ("/guarded", guarded), ("/open", open_after)}
    deadline = time.monotonic() + 120
    runs = _logged_runs(logs, group)
    while not expected <= set(runs):
        assert time.monotonic() < deadline, (
            f"the admitted requests' runs never all reached the log group; logged {len(runs)} runs"
        )
        time.sleep(2)
        runs = _logged_runs(logs, group)
    assert [rid for path, rid in runs if path == "/guarded"] == [guarded], (
        f"the function must run for /guarded only for the request carrying the header; "
        f"logged {len([1 for path, _ in runs if path == '/guarded'])} /guarded runs"
    )
    assert refused_id not in {rid for _, rid in runs}, "the 401 request reached the function"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
