"""traced-stage-maps-lambda-nodes-while-untraced-twin-maps-no-stage-node."""
from __future__ import annotations

import datetime
import io
import json
import secrets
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

CHECK = "traced-stage-maps-lambda-nodes-while-untraced-twin-maps-no-stage-node"
GROUP = "tracing"
SERVICES = ["apigateway", "lambda", "xray"]

_HANDLER = """
exports.handler = async () => ({ statusCode: 200, body: "mapped" });
"""


def _gone(undo, *missing: str):
    """Run undo(); only the resource's own not-found codes count as already deleted."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_it


def _left(ctx, cap_s: float) -> float:
    remaining = ctx.time_left()
    return cap_s if remaining is None else max(1.0, min(cap_s, remaining - 5.0))


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.js", source)
    return buf.getvalue()


def _drop_api(apigw, api_id: str) -> None:
    """DeleteRestApi is rate limited per account; back off a bounded number of times."""
    for attempt in range(6):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 5:
                raise
            time.sleep(2 * 2**attempt)


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _trace_header() -> str:
    """A fresh sampled X-Ray trace header, so every request is recorded where tracing is on."""
    return f"Root=1-{int(time.time()):08x}-{secrets.token_hex(12)};Sampled=1"


def _signed_get(ctx, url: str):
    """(status, body) of one SigV4-signed, sampled GET to a stage; an HTTP error is returned."""
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    signed = AWSRequest(method="GET", url=url, headers={"X-Amzn-Trace-Id": _trace_header()})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    request = urllib.request.Request(url, headers=dict(signed.headers.items()), method="GET")
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as resp:  # noqa: S310
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()
    except OSError as exc:  # the stage host can take a moment to resolve
        return None, repr(exc).encode()


def _graph(xray, since: datetime.datetime) -> list:
    """Every service-graph node from `since` until now."""
    now = datetime.datetime.now(datetime.timezone.utc)
    nodes, token = [], None
    while True:
        kwargs = {"StartTime": since, "EndTime": now}
        if token:
            kwargs["NextToken"] = token
        page = xray.get_service_graph(**kwargs)
        nodes.extend(page.get("Services", []))
        token = page.get("NextToken")
        if not token:
            return nodes


def _node(nodes: list, node_type: str, name: str):
    return next((n for n in nodes if n.get("Type") == node_type and n.get("Name") == name), None)


def _downstream(nodes: list, node: dict) -> list:
    """(type, name) of each node `node` has an edge to."""
    by_ref = {n["ReferenceId"]: n for n in nodes}
    return sorted(
        (by_ref[e["ReferenceId"]].get("Type"), by_ref[e["ReferenceId"]].get("Name"))
        for e in node.get("Edges", []) if e["ReferenceId"] in by_ref
    )


def _drive_until_mapped(ctx, xray, since, urls, stage_node, *, min_total=1, cap_s=240.0):
    """Send one request to each of `urls` every 15 s until the graph shows `stage_node` with at
    least `min_total` requests; return the graph then. Raises on deadline."""
    deadline = time.monotonic() + _left(ctx, cap_s)
    next_send, answers, reads = 0.0, [], 0
    while True:
        if time.monotonic() >= next_send:
            answers = [_signed_get(ctx, url) for url in urls]
            next_send = time.monotonic() + 15
        nodes = _graph(xray, since)
        node = _node(nodes, "AWS::ApiGateway::Stage", stage_node)
        if node and node.get("SummaryStatistics", {}).get("TotalCount", 0) >= min_total:
            return nodes, node
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"the service graph never showed stage node {stage_node!r} with {min_total}+ "
                f"requests; last stage answers {[(s, b[:80]) for s, b in answers]!r}"
            )
        time.sleep(min(2 * 1.5**reads, 10))  # back off from 2 s: the graph fills in tens of seconds
        reads += 1


@tags(
    "axis:negative-delivery", "cap:c3", "concern:data-plane",
    "dp:endpoint", "plane:data",
)
def run(ctx) -> None:
    """A traced REST API stage maps itself, the Lambda service and the function as linked X-Ray
    nodes; an untraced twin stage sent the same requests maps no stage node of its own until
    tracing is turned on for it, then links to the same Lambda service node.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-using-xray-maps.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    apigw = ctx.client("apigateway")
    xray = ctx.client("xray")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    role = ctx.unique_name("sim2real-xsvc-xmap-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="send-traces",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Resource": "*",
                           "Action": ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]}],
        }),
    )
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="send-traces"), "NoSuchEntity"
    ))

    fn = ctx.unique_name("sim2real-xsvc-xmap-")
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="nodejs22.x", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=10, MemorySize=128,
                TracingConfig={"Mode": "Active"}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 10))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    fn_arn = lam.get_function_configuration(FunctionName=fn)["FunctionArn"]

    api_name = ctx.unique_name("sim2real-xsvc-xmap-")
    api_id = apigw.create_rest_api(
        name=api_name, endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="work")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="AWS_IAM")
    apigw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="GET", type="AWS_PROXY",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations",
    )
    lam.add_permission(
        FunctionName=fn, StatementId="stage-get-work", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/GET/work",
    )
    deployment = apigw.create_deployment(restApiId=api_id)["id"]
    apigw.create_stage(restApiId=api_id, stageName="traced", deploymentId=deployment,
                       tracingEnabled=True)
    apigw.create_stage(restApiId=api_id, stageName="quiet", deploymentId=deployment,
                       tracingEnabled=False)
    traced_url = f"{ctx.rest_api_url(api_id, 'traced')}/work"
    quiet_url = f"{ctx.rest_api_url(api_id, 'quiet')}/work"
    traced_node, quiet_node = f"{api_name}/traced", f"{api_name}/quiet"

    # Both stages get the same requests at the same moments, so the traced stage's arrival in
    # the graph bounds how long the quiet stage's node would have taken.
    nodes, stage = _drive_until_mapped(ctx, xray, since, [traced_url, quiet_url], traced_node)
    first_total = stage["SummaryStatistics"]["TotalCount"]
    nodes, stage = _drive_until_mapped(
        ctx, xray, since, [traced_url, quiet_url], traced_node, min_total=first_total + 1
    )

    links = _downstream(nodes, stage)
    assert ("AWS::Lambda", fn) in links, (
        f"the traced stage node must link to the Lambda service node of its function; "
        f"its edges reach {links!r}"
    )
    service = _node(nodes, "AWS::Lambda", fn)
    function_links = _downstream(nodes, service)
    assert ("AWS::Lambda::Function", fn) in function_links, (
        f"the Lambda service node must link to the function's own node; "
        f"its edges reach {function_links!r}"
    )
    assert _node(nodes, "AWS::ApiGateway::Stage", quiet_node) is None, (
        "the untraced twin stage served the same requests but appears in the service graph "
        f"as {_node(nodes, 'AWS::ApiGateway::Stage', quiet_node)!r}"
    )

    apigw.update_stage(
        restApiId=api_id, stageName="quiet",
        patchOperations=[{"op": "replace", "path": "/tracingEnabled", "value": "true"}],
    )
    nodes, stage = _drive_until_mapped(ctx, xray, since, [quiet_url], quiet_node)
    links = _downstream(nodes, stage)
    assert ("AWS::Lambda", fn) in links, (
        f"once traced, the twin stage node must link to the same Lambda service node; "
        f"its edges reach {links!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
