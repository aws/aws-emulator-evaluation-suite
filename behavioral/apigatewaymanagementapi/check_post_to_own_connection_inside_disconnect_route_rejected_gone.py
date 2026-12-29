"""post-to-own-connection-inside-disconnect-route-rejected-gone."""
from __future__ import annotations

import io
import json
import re
import ssl
import time
import zipfile
from datetime import datetime

import websocket
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-to-own-connection-inside-disconnect-route-rejected-gone"
GROUP = "connection-state"
SERVICES = ["apigatewaymanagementapi"]

_TAG = {"sim2real": "agwmgmt-disconnect-route-post"}

# The function posts to the connection that invoked it and records what the call answered.
_HANDLER = '''
import json
import os

import boto3
from botocore.exceptions import ClientError

_ddb = boto3.client("dynamodb")


def handler(event, context):
    rc = event["requestContext"]
    cid = rc["connectionId"]
    route = rc["routeKey"]
    mgmt = boto3.client(
        "apigatewaymanagementapi", endpoint_url="https://" + rc["domainName"] + "/" + rc["stage"]
    )
    body = json.dumps({"route": route, "cid": cid}).encode()
    try:
        mgmt.post_to_connection(ConnectionId=cid, Data=body)
        code, msg = "OK", ""
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        msg = exc.response["Error"].get("Message", "")
    _ddb.put_item(
        TableName=os.environ["TABLE"],
        Item={"cid": {"S": cid}, "route": {"S": route}, "code": {"S": code}, "msg": {"S": msg}},
    )
    return {"statusCode": 200}
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("handler.py", _HANDLER)
    return buf.getvalue()


def _sslopt(verify) -> dict:
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _open(ctx, url: str):
    """Open the client socket, retrying only while the new stage is still coming up."""
    last = None
    for _ in range(10):
        try:
            return websocket.create_connection(url, timeout=20, sslopt=_sslopt(ctx.http_verify))
        except websocket.WebSocketBadStatusException as exc:
            if exc.status_code not in (403, 404, 500, 502, 503, 504):
                raise
            last = f"handshake status {exc.status_code}"
        except (OSError, websocket.WebSocketException) as exc:
            last = f"{type(exc).__name__}: {exc}"
        time.sleep(2)
    raise AssertionError(f"the stage never accepted a WebSocket handshake; last answer: {last}")


def _record(ddb, table: str, cid: str, route: str, budget_s: float = 30.0) -> dict | None:
    """The outcome the function stored for ``route`` on ``cid``, polled until it is written."""
    deadline = time.monotonic() + budget_s
    while True:
        item = ddb.get_item(
            TableName=table, Key={"cid": {"S": cid}, "route": {"S": route}}, ConsistentRead=True
        ).get("Item")
        if item is not None or time.monotonic() > deadline:
            return item
        time.sleep(1)


def _frame(ws) -> dict:
    raw = ws.recv()
    text = raw.decode() if isinstance(raw, bytes) else raw
    return json.loads(text)


def _connect_and_echo(ctx, url: str) -> tuple:
    """Open a connection, send one message, and return the socket and the first frame it reads."""
    ws = _open(ctx, url)
    ctx.on_cleanup(ws.close)
    ws.send(json.dumps({"action": "hello"}))
    return ws, _frame(ws)


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """PostToConnection from a $disconnect route to the connection that just closed answers
    GoneException, while the same call from $default on that connection delivered while it was open.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-how-to-call-websocket-api-connections.html
    """
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")
    apigw = ctx.client("apigatewayv2")
    tag_list = [{"Key": k, "Value": v} for k, v in _TAG.items()]

    api = apigw.create_api(
        Name=ctx.unique_name("sim2real-dpost-"), ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action", Tags=_TAG,
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda a=api_id: apigw.delete_api(ApiId=a), "NotFoundException"))

    table = ctx.unique_name("sim2real-dpost-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=tag_list,
        AttributeDefinitions=[{"AttributeName": "cid", "AttributeType": "S"},
                              {"AttributeName": "route", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "cid", "KeyType": "HASH"},
                   {"AttributeName": "route", "KeyType": "RANGE"}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: ddb.delete_table(TableName=t), "ResourceNotFoundException"))
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-dpost-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
             "Principal": {"Service": "lambda.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag_list)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "execute-api:ManageConnections",
         "Resource": f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*"},
        {"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="connections", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="connections"),
                             "NoSuchEntity"))

    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    fn = ctx.unique_name("sim2real-dpost-")
    fn_arn = None
    for _ in range(10):  # a new role is refused until Lambda can assume it
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="handler.handler",
                Code={"ZipFile": _zip()}, Timeout=10, Environment={"Variables": {"TABLE": table}},
                Tags=_TAG,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            time.sleep(2)
    assert fn_arn, "Lambda never accepted the new execution role"
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(
        FunctionName=fn, StatementId="ws-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*",
    )

    integ = apigw.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=fn_arn)
    for key in ("$default", "$disconnect"):
        apigw.create_route(ApiId=api_id, RouteKey=key, Target=f"integrations/{integ['IntegrationId']}")
    apigw.create_stage(ApiId=api_id, StageName="live")
    apigw.create_deployment(ApiId=api_id, StageName="live")
    url = ctx.stage_url(api["ApiEndpoint"], "live")
    mgmt = ctx.client("apigatewaymanagementapi", endpoint_url=ctx.stage_url(api["ApiEndpoint"], "live", management=True))

    # Positive control first: a $default post reaches the socket once the function's grant applies.
    warm = None
    for _ in range(6):
        ws = _open(ctx, url)
        ctx.on_cleanup(ws.close)
        ws.send(json.dumps({"action": "hello"}))
        try:
            warm = _frame(ws)
        except websocket.WebSocketTimeoutException:
            warm = None
        ws.close()
        if warm is not None:
            break
        time.sleep(5)  # poll-interval: a new inline role policy exposes no state to poll
    assert warm is not None and warm["route"] == "$default", (
        f"a $default post to its own open connection never reached the socket; last frame {warm!r}"
    )

    ws, first = _connect_and_echo(ctx, url)
    cid = first["cid"]
    assert re.fullmatch(r"[A-Za-z0-9_=+/-]{8,128}", cid), f"connection id has an unexpected shape: {cid!r}"
    assert first["route"] == "$default", f"the first frame on the new socket came from {first['route']!r}"
    on_default = _record(ddb, table, cid, "$default")
    assert on_default is not None and on_default["code"]["S"] == "OK", (
        f"the post from $default on the open connection answered {on_default!r}"
    )
    open_at = mgmt.get_connection(ConnectionId=cid).get("ConnectedAt")
    assert isinstance(open_at, datetime), f"GetConnection on the open connection read ConnectedAt {open_at!r}"

    ws.close()
    on_disconnect = _record(ddb, table, cid, "$disconnect", budget_s=60.0)
    assert on_disconnect is not None, "the $disconnect route stored no outcome after the client closed"
    got = (on_disconnect["code"]["S"], on_disconnect["msg"]["S"])
    assert got == ("GoneException", ""), f"posting inside $disconnect answered {got!r}"

    try:
        mgmt.get_connection(ConnectionId=cid)
    except ClientError as exc:
        gone = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError("GetConnection still found the connection after its $disconnect route ran")
    assert gone == ("GoneException", ""), f"GetConnection on the closed connection answered {gone!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
