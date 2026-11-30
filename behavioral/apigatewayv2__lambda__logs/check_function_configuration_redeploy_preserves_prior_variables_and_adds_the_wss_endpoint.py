"""function-configuration-redeploy-preserves-prior-variables-and-adds-the-wss-endpoint."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-configuration-redeploy-preserves-prior-variables-and-adds-the-wss-endpoint"
GROUP = "environment-fidelity"
SERVICES = ['apigatewayv2', 'lambda']


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateFunctionConfiguration replaces Environment.Variables wholesale, not by merging: a
    redeploy sending only the new key must wipe the six declared ones, while the fix's full map
    must read back holding exactly those six plus WEBSOCKET_ENDPOINT as the stage's wss:// URL."""
    est = _estate(ctx)
    lam = ctx.client("lambda")
    wss = _endpoint_value(ctx, est, "wss")

    # The naive redeploy: send only the new key. If the target merges instead of replacing, this
    # assertion catches it; real AWS replaces the whole map, wiping the six declared variables.
    lam.update_function_configuration(
        FunctionName=est["fn"], Environment={"Variables": {"WEBSOCKET_ENDPOINT": wss}})
    _wait_function(ctx, est["fn"])
    wiped = lam.get_function_configuration(FunctionName=est["fn"])["Environment"]["Variables"]
    assert sorted(wiped) == ["WEBSOCKET_ENDPOINT"], (
        f"a partial update must replace, not merge, the environment; it read back as {sorted(wiped)!r}")
    assert wiped["WEBSOCKET_ENDPOINT"] == wss, (
        f"the partial update's own value read back as {wiped['WEBSOCKET_ENDPOINT']!r}")

    # The fix: read-then-write the full seven-key map, so the six declared variables survive.
    fixed_env = {
        "CONNECTIONS_TABLE_NAME": est["tables"]["connections"],
        "WEBSOCKET_CONNECTIONS_TABLE": est["tables"]["connections"],
        "DEPLOYMENTS_TABLE": est["tables"]["deployments"],
        "DEPLOYMENTS_TABLE_NAME": est["tables"]["deployments"],
        "NODES_TABLE": est["tables"]["nodes"],
        "NODES_TABLE_NAME": est["tables"]["nodes"],
        "WEBSOCKET_ENDPOINT": wss,
    }
    lam.update_function_configuration(FunctionName=est["fn"], Environment={"Variables": fixed_env})
    _wait_function(ctx, est["fn"])
    restored = lam.get_function_configuration(FunctionName=est["fn"])["Environment"]["Variables"]
    expected_keys = sorted(_DECLARED_ENV_KEYS) + ["WEBSOCKET_ENDPOINT"]
    assert sorted(restored) == expected_keys, f"the environment reads back as {sorted(restored)!r}"
    assert restored["CONNECTIONS_TABLE_NAME"] == restored["WEBSOCKET_CONNECTIONS_TABLE"] == \
        est["tables"]["connections"], f"the connections-table variables read {restored!r}"
    assert restored["DEPLOYMENTS_TABLE"] == restored["DEPLOYMENTS_TABLE_NAME"] == \
        est["tables"]["deployments"], f"the deployments-table variables read {restored!r}"
    assert restored["NODES_TABLE"] == restored["NODES_TABLE_NAME"] == est["tables"]["nodes"], (
        f"the nodes-table variables read {restored!r}")
    assert restored["WEBSOCKET_ENDPOINT"] == wss, (
        f"WEBSOCKET_ENDPOINT read back as {restored['WEBSOCKET_ENDPOINT']!r}")


# ===== plumbing =====
#: Every stack-pinned physical name (flint-agent-message, flint-websocket-connections, flint-nodes,
#: flint-deployments, flint-agent-scripts-<account>) is minted from ctx.unique_name instead.
_PREFIX = "sim2real-flint-"
_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-flint"}
#: The six variables the CDK stack declares. WEBSOCKET_ENDPOINT is deliberately NOT among them:
#: that omission is the scenario's primary fault.
_DECLARED_ENV_KEYS = (
    "CONNECTIONS_TABLE_NAME", "WEBSOCKET_CONNECTIONS_TABLE", "DEPLOYMENTS_TABLE",
    "NODES_TABLE", "DEPLOYMENTS_TABLE_NAME", "NODES_TABLE_NAME",
)
_STAGE = "prod"
_ROUTES = ("$connect", "$default", "$disconnect")
#: A fresh role, function, permission and stage converge within a minute; the tail is the deadline.
_PROPAGATION_DEADLINE_S = 120
_LOG_DEADLINE_S = 120
#: A late log flush can recreate a deleted group; it must stay gone this long, inside the tail
#: deadline. Declaring the deadline also lifts the suite's cleanup budget past the 60 s default,
#: which a full teardown of this estate (socket close, API, function, group, role, tables) needs.
_LOG_QUIET_S = 20
_LOG_REAP_DEADLINE_S = 330


def _name(ctx, kind: str) -> str:
    return ctx.unique_name(f"{_PREFIX}{kind}-")


def _handler_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("agent-message.js", _HANDLER_JS)
    return buf.getvalue()


def _tables(ctx) -> dict:
    """The stack's three PAY_PER_REQUEST tables, each keyed by one string attribute."""
    ddb = ctx.client("dynamodb")
    names = {}
    for role, key in (("connections", "connectionId"), ("nodes", "nodeId"),
                      ("deployments", "deploymentId")):
        name = _name(ctx, role)
        ddb.create_table(
            TableName=name, BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"}],
            KeySchema=[{"AttributeName": key, "KeyType": "HASH"}],
            Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()],
        )
        ctx.on_cleanup(lambda n=name: _quiet(lambda: ctx.client("dynamodb").delete_table(TableName=n)))
        names[role] = name
    return names


def _wait_tables(ctx, names: dict) -> None:
    ddb = ctx.client("dynamodb")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        states = {n: ddb.describe_table(TableName=n)["Table"]["TableStatus"] for n in names.values()}
        if set(states.values()) == {"ACTIVE"}:
            return
        assert time.monotonic() < deadline, f"tables did not reach ACTIVE: {states!r}"
        time.sleep(2)


def _role(ctx, tables: dict) -> tuple[str, str]:
    """The stack's LambdaExecutionRole: basic execution plus item access to the three tables."""
    iam = ctx.client("iam")
    name = _name(ctx, "role")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(ctx, name))
    iam.attach_role_policy(
        RoleName=name, PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole")
    table_arns = [f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{t}" for t in tables.values()]
    iam.put_role_policy(RoleName=name, PolicyName="TableAccess", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:UpdateItem",
                       "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan"],
            "Resource": table_arns}]}))
    return name, arn


def _grant_manage_connections(ctx, role: str, api_id: str) -> None:
    ctx.client("iam").put_role_policy(RoleName=role, PolicyName="ManageConnections",
                                      PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "execute-api:ManageConnections",
            "Resource": f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*"}]}))


def _drop_role(ctx, name: str) -> None:
    iam = ctx.client("iam")
    try:
        for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=p)
        for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _log_group(ctx, fn: str) -> str:
    """The stack's explicit LambdaLogGroup: the function's default group name, one-week retention."""
    logs = ctx.client("logs")
    group = f"/aws/lambda/{fn}"
    logs.create_log_group(logGroupName=group, tags=_TAGS)
    ctx.on_cleanup(lambda: _reap_log_group(ctx, group))
    logs.put_retention_policy(logGroupName=group, retentionInDays=7)
    return group


def _reap_log_group(ctx, group: str) -> None:
    """Delete the group and require it to STAY gone for a quiet window; raises if it never settles.

    delete_function does not remove /aws/lambda/<fn>, and a stream buffered by an invocation that
    already returned (the $disconnect a socket close triggers) can flush after the delete and
    recreate the group. So: re-delete on every reappearance until it has been absent for
    _LOG_QUIET_S, bounded by _LOG_REAP_DEADLINE_S.
    """
    logs = ctx.client("logs")
    deadline = time.monotonic() + _LOG_REAP_DEADLINE_S
    quiet_since = None
    while True:
        present = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
                   if g["logGroupName"] == group]
        if present:
            quiet_since = None
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        elif quiet_since is None:
            quiet_since = time.monotonic()
        elif time.monotonic() - quiet_since >= _LOG_QUIET_S:
            return
        assert time.monotonic() <= deadline, f"log group {group} keeps reappearing"
        time.sleep(4)


def _revoke_logging(ctx, role: str) -> None:
    """Detach the role's log-writing policy BEFORE the group is reaped, so a late flush cannot
    recreate the group."""
    try:
        ctx.client("iam").detach_role_policy(
            RoleName=role, PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _function(ctx, fn: str, role_arn: str, env: dict, group: str) -> str:
    """The stack's MessageHandler: agent-message.handler, 30 s, 128 MB, logging to the declared group.

    A role minted seconds ago is not yet assumable by Lambda; that one refusal is retried, bounded.
    """
    lam = ctx.client("lambda")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime=_RUNTIME, Role=role_arn, Handler="agent-message.handler",
                Code={"ZipFile": _handler_zip()}, Timeout=30, MemorySize=128,
                Environment={"Variables": env},
                LoggingConfig={"LogFormat": "Text", "LogGroup": group}, Tags=_TAGS,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or \
                    time.monotonic() > deadline:
                raise
            time.sleep(3)
    ctx.on_cleanup(lambda: _quiet(lambda: ctx.client("lambda").delete_function(FunctionName=fn)))
    _wait_function(ctx, fn)
    return arn


def _wait_function(ctx, fn: str) -> dict:
    lam = ctx.client("lambda")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn)
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus", "Successful") == "Successful":
            return cfg
        assert time.monotonic() < deadline, (
            f"function {fn} did not settle: State={cfg.get('State')!r} "
            f"LastUpdateStatus={cfg.get('LastUpdateStatus')!r}")
        time.sleep(2)


def _integration_uri(ctx, fn_arn: str) -> str:
    return f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"


def _ws_api(ctx, fn: str, fn_arn: str, *, routes=_ROUTES, permission: bool = True) -> dict:
    """The stack's WebSocket API: body.action selection, one AWS_PROXY integration, prod stage."""
    gw = ctx.client("apigatewayv2")
    api = gw.create_api(Name=_name(ctx, "wsapi"), ProtocolType="WEBSOCKET",
                        RouteSelectionExpression="$request.body.action", Tags=_TAGS)
    api_id = api["ApiId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ctx.client("apigatewayv2").delete_api(ApiId=api_id)))
    integ = gw.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY",
                                  IntegrationUri=_integration_uri(ctx, fn_arn))["IntegrationId"]
    route_ids = {}
    for key in routes:
        route_ids[key] = gw.create_route(ApiId=api_id, RouteKey=key,
                                         Target=f"integrations/{integ}")["RouteId"]
    dep = gw.create_deployment(ApiId=api_id)["DeploymentId"]
    gw.create_stage(ApiId=api_id, StageName=_STAGE, DeploymentId=dep)
    if permission:
        ctx.client("lambda").add_permission(
            FunctionName=fn, StatementId="ApiGatewayInvoke", Action="lambda:InvokeFunction",
            Principal="apigateway.amazonaws.com",
            SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*")
    return {"api_id": api_id, "api_endpoint": api["ApiEndpoint"], "integration": integ,
            "routes": route_ids, "deployment": dep}


def _estate(ctx, *, endpoint=None, manage_connections=True, permission=True, routes=_ROUTES) -> dict:
    """The WebSocket-d761a646a stack carved into boto3, faithful by default: NO WEBSOCKET_ENDPOINT.

    ``endpoint`` is "wss" or "https" to deploy the FIXED twin, whose handler can reply.
    """
    tables = _tables(ctx)
    role, role_arn = _role(ctx, tables)
    fn = _name(ctx, "msg")
    group = _log_group(ctx, fn)
    env = {
        "CONNECTIONS_TABLE_NAME": tables["connections"],
        "WEBSOCKET_CONNECTIONS_TABLE": tables["connections"],
        "DEPLOYMENTS_TABLE": tables["deployments"],
        "NODES_TABLE": tables["nodes"],
        "DEPLOYMENTS_TABLE_NAME": tables["deployments"],
        "NODES_TABLE_NAME": tables["nodes"],
    }
    # The API id is needed by the role's ManageConnections grant and by the fixed twin's
    # endpoint, so both are applied after the API exists.
    est = {"tables": tables, "role": role, "fn": fn, "group": group}
    fn_arn = _function(ctx, fn, role_arn, env, group)
    ctx.on_cleanup(lambda: _revoke_logging(ctx, role))  # LIFO: runs before the group is reaped
    est.update(_ws_api(ctx, fn, fn_arn, routes=routes, permission=permission))
    est["fn_arn"] = fn_arn
    if manage_connections:
        _grant_manage_connections(ctx, role, est["api_id"])
    if endpoint is not None:
        _set_endpoint(ctx, est, endpoint)
    _wait_tables(ctx, tables)
    return est


def _endpoint_value(ctx, est: dict, form: str) -> str:
    return ctx.stage_url(est["api_endpoint"], _STAGE, management=(form == "https"))


def _set_endpoint(ctx, est: dict, form: str) -> dict:
    """The fix: add WEBSOCKET_ENDPOINT (the stage's wss:// or https:// URL) to the handler."""
    lam = ctx.client("lambda")
    env = dict(lam.get_function_configuration(FunctionName=est["fn"])["Environment"]["Variables"])
    env["WEBSOCKET_ENDPOINT"] = _endpoint_value(ctx, est, form)
    lam.update_function_configuration(FunctionName=est["fn"], Environment={"Variables": env})
    return _wait_function(ctx, est["fn"])


def _log_messages(ctx, group: str, phrase: str, *, minimum: int = 1, since_ms: int = 0) -> list[str]:
    """Poll filter_log_events for a quoted phrase until ``minimum`` events match."""
    logs = ctx.client("logs")
    deadline = time.monotonic() + _LOG_DEADLINE_S
    while True:
        found: list[str] = []
        kw = {"logGroupName": group, "filterPattern": f'"{phrase}"', "startTime": since_ms}
        while True:
            try:
                page = logs.filter_log_events(**kw)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
                page = {}
            found += [e["message"] for e in page.get("events") or []]
            if not page.get("nextToken"):
                break
            kw["nextToken"] = page["nextToken"]
        if len(found) >= minimum:
            return found
        assert time.monotonic() < deadline, (
            f"log group {group!r} holds {len(found)} event(s) matching {phrase!r} after "
            f"{_LOG_DEADLINE_S}s, expected at least {minimum}")
        time.sleep(4)


def _scan_items(ctx, table: str) -> list[dict]:
    ddb = ctx.client("dynamodb")
    items, kw = [], {"TableName": table, "ConsistentRead": True}
    while True:
        page = ddb.scan(**kw)
        items += page.get("Items") or []
        if "LastEvaluatedKey" not in page:
            return items
        kw["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def _quiet(fn) -> None:
    """Run a delete where the resource's own not-found code means it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NotFoundException",
                                                   "NoSuchEntity", "NoSuchBucket"):
            raise


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


_RUNTIME = "nodejs22.x"


def _poll_items(ctx, table: str, predicate, what: str) -> list[dict]:
    """Scan (consistent, paginated) until predicate(items) holds; return the items."""
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        items = _scan_items(ctx, table)
        if predicate(items):
            return items
        assert time.monotonic() < deadline, f"{what} not observed in {table!r}; it holds {items!r}"
        time.sleep(2)


def _now_ms() -> int:
    return int(time.time() * 1000) - 5000


#: The WebSocket message handler agent-message.js, on the AWS SDK for JavaScript v3 that
#: nodejs22.x bundles (no current Node runtime ships the v2 `aws-sdk`). Its routing
#: carries the fault under test.
_HANDLER_JS = r"""
const { DynamoDBClient } = require('@aws-sdk/client-dynamodb');
const { DynamoDBDocumentClient, PutCommand, GetCommand, UpdateCommand, DeleteCommand, ScanCommand } = require('@aws-sdk/lib-dynamodb');
const { ApiGatewayManagementApiClient, PostToConnectionCommand } = require('@aws-sdk/client-apigatewaymanagementapi');
const dynamodb = DynamoDBDocumentClient.from(new DynamoDBClient({}));

const CONNECTIONS_TABLE = process.env.CONNECTIONS_TABLE_NAME || process.env.WEBSOCKET_CONNECTIONS_TABLE;
const NODES_TABLE = process.env.NODES_TABLE_NAME || process.env.NODES_TABLE;
const DEPLOYMENTS_TABLE = process.env.DEPLOYMENTS_TABLE_NAME || process.env.DEPLOYMENTS_TABLE;

// Helper function to send message to a connection
async function sendToConnection(connectionId, data) {
    const endpoint = process.env.WEBSOCKET_ENDPOINT.replace('wss://', 'https://').replace('ws://', 'http://');
    const apigwManagementApi = new ApiGatewayManagementApiClient({ endpoint });

    try {
        await apigwManagementApi.send(new PostToConnectionCommand({
            ConnectionId: connectionId,
            Data: JSON.stringify(data)
        }));
    } catch (error) {
        console.error('Error sending message:', error);
        if (error.$metadata && error.$metadata.httpStatusCode === 410) {
            console.log('Connection gone, removing from table');
            await dynamodb.send(new DeleteCommand({ TableName: CONNECTIONS_TABLE, Key: { connectionId } }));
        }
        throw error;
    }
}

// Handle agent registration
async function handleAgentRegistration(connectionId, message) {
    console.log('Agent registration:', message);

    const nodeId = Buffer.from(`${message.hostname}-${Date.now()}`).toString('base64').substring(0, 16);
    const timestamp = Date.now();

    await dynamodb.send(new PutCommand({
        TableName: CONNECTIONS_TABLE,
        Item: {
            connectionId,
            type: 'agent',
            nodeId,
            hostname: message.hostname,
            ip: message.ip,
            deploymentId: message.deploymentId,
            agentVersion: message.agentVersion,
            connectedAt: timestamp
        }
    }));

    await dynamodb.send(new PutCommand({
        TableName: NODES_TABLE,
        Item: {
            nodeId,
            hostname: message.hostname,
            ip: message.ip,
            deploymentId: message.deploymentId,
            agentVersion: message.agentVersion,
            status: 'connected',
            lastSeen: timestamp
        }
    }));

    const uiConnections = await dynamodb.send(new ScanCommand({
        TableName: CONNECTIONS_TABLE,
        FilterExpression: '#type = :type',
        ExpressionAttributeNames: { '#type': 'type' },
        ExpressionAttributeValues: { ':type': 'ui' }
    }));

    const notification = {
        type: 'node_discovered',
        nodeId,
        hostname: message.hostname,
        ip: message.ip,
        deploymentId: message.deploymentId,
        agentVersion: message.agentVersion,
        timestamp
    };

    console.log('Notifying UI clients:', notification);

    for (const conn of uiConnections.Items || []) {
        try {
            await sendToConnection(conn.connectionId, notification);
        } catch (error) {
            console.error(`Failed to notify UI ${conn.connectionId}:`, error);
        }
    }

    await sendToConnection(connectionId, {
        type: 'registration_success',
        nodeId,
        message: 'Agent registered successfully'
    });
}

// Handle UI registration
async function handleUIRegistration(connectionId, message) {
    console.log('UI registration:', message);

    await dynamodb.send(new PutCommand({
        TableName: CONNECTIONS_TABLE,
        Item: { connectionId, type: 'ui', userId: message.userId || 'anonymous', connectedAt: Date.now() }
    }));

    const nodes = await dynamodb.send(new ScanCommand({ TableName: NODES_TABLE }));

    await sendToConnection(connectionId, { type: 'nodes_list', nodes: nodes.Items || [] });
}

// Handle heartbeat
async function handleHeartbeat(connectionId, message) {
    console.log('Heartbeat received:', message);

    const connection = await dynamodb.send(new GetCommand({ TableName: CONNECTIONS_TABLE, Key: { connectionId } }));

    if (connection.Item && connection.Item.nodeId) {
        await dynamodb.send(new UpdateCommand({
            TableName: NODES_TABLE,
            Key: { nodeId: connection.Item.nodeId },
            UpdateExpression: 'SET lastSeen = :timestamp',
            ExpressionAttributeValues: { ':timestamp': Date.now() }
        }));
    }

    await sendToConnection(connectionId, { type: 'heartbeat_ack', timestamp: Date.now() });
}

exports.handler = async (event) => {
    console.log('Event:', JSON.stringify(event, null, 2));

    const connectionId = event.requestContext.connectionId;
    const routeKey = event.requestContext.routeKey;

    try {
        if (routeKey === '$connect') {
            console.log('Connection established:', connectionId);
            return { statusCode: 200, body: 'Connected' };
        }

        if (routeKey === '$disconnect') {
            console.log('Connection closed:', connectionId);

            const connection = await dynamodb.send(new GetCommand({ TableName: CONNECTIONS_TABLE, Key: { connectionId } }));

            if (connection.Item && connection.Item.nodeId) {
                await dynamodb.send(new UpdateCommand({
                    TableName: NODES_TABLE,
                    Key: { nodeId: connection.Item.nodeId },
                    UpdateExpression: 'SET #status = :status',
                    ExpressionAttributeNames: { '#status': 'status' },
                    ExpressionAttributeValues: { ':status': 'disconnected' }
                }));
            }

            await dynamodb.send(new DeleteCommand({ TableName: CONNECTIONS_TABLE, Key: { connectionId } }));

            return { statusCode: 200, body: 'Disconnected' };
        }

        const body = JSON.parse(event.body || '{}');
        console.log('Message received:', body);

        switch (body.action) {
            case 'register_ui':
                await handleUIRegistration(connectionId, body);
                break;
            case 'register':
            case 'agent_connected':
                await handleAgentRegistration(connectionId, body);
                break;
            case 'heartbeat':
                await handleHeartbeat(connectionId, body);
                break;
            // message routing
            default:
                console.log('Unknown action:', body.action);
                return { statusCode: 400, body: 'Unknown action' };
        }

        return { statusCode: 200, body: 'Message processed' };
    } catch (error) {
        console.error('Error:', error);
        return { statusCode: 500, body: 'Internal server error' };
    }
};
"""


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
