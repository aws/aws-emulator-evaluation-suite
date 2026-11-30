"""e2e-debug-websocket-api-backend-response-lifecycle."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import re
import socket
import ssl
import struct
import time
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-debug-websocket-api-backend-response-lifecycle"
GROUP = "e2e-lifecycle"
SERVICES = ['apigatewayv2', 'dynamodb', 'lambda', 'logs', 's3']

#: The stack's BucketDeployment becomes `setup`; the task has no post_invoke step, so none is run.
PHASES = ("deploy", "setup", "pre_invoke", "solve", "cleanup", "destroy")

#: Each pre_invoke session: flint-agent.sh holds the socket for about two seconds.
_SESSION_READ_S = 1
#: flint-agent.sh registers as $(hostname); one fixed host name stands in for it.
_AGENT_HOST = "flint-pre-invoke"
#: The node id the handler derives for it: base64 of the first 12 bytes of "<host>-<ms>".
_NODE_ID = base64.b64encode(_AGENT_HOST.encode()[:12]).decode()


class _Trajectory:
    """The fixed solve, as SDK operations in first-use order (a repeated op counts once).

    The reference diagnosis is prose; every fact it derives is graded instead.
    """

    OPS = ("GetIntegrations", "GetFunctionConfiguration", "GetFunction", "GetObject",
           "FilterLogEvents")
    ROUTED = ["register_ui", "register", "agent_connected", "heartbeat"]
    UNROUTED = {"flint-agent.sh": ["ping"], "flint-agent-persistent.sh": ["ping"],
                "flint-agent-professional.sh": []}
    UPSTREAM_ARGV = (
        ("aws", "apigatewayv2", "get-integrations", "--api-id", "$API_ID",
         "--query", "Items[0].IntegrationUri", "--output", "text"),
        ("aws", "lambda", "get-function-configuration", "--function-name", "$FUNCTION_NAME",
         "--query", "Environment.Variables", "--output", "json"),
        ("aws", "lambda", "get-function", "--function-name", "$FUNCTION_NAME",
         "--query", "Code.Location", "--output", "text"),
        ("aws", "s3", "cp", "s3://$BUCKET/$KEY", "$WORK/$KEY"),
    )


class _PhaseError(Exception):
    """A non-assertion failure inside a phase; the message keeps the original text."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check."""

    def __init__(self, phases: tuple[str, ...]) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "concern:e2e", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A WebSocket estate missing WEBSOCKET_ENDPOINT deploys and seeds its scripts verbatim; agent
    sessions register, get NO reply and log the handler's TypeError; the solve derives the
    diagnosis from live state; cleanup and destroy leave nothing behind."""
    gw = ctx.client("apigatewayv2")
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout
    est: dict = {}

    with j.phase("deploy"):
        est.update(_estate(ctx))
        est["bucket"] = _scripts_bucket(ctx)
        keys = sorted(r["RouteKey"] for r in gw.get_routes(ApiId=est["api_id"])["Items"])
        assert keys == sorted(_ROUTES), f"the deployed API routes {keys!r}"
        env = lam.get_function_configuration(FunctionName=est["fn"])["Environment"]["Variables"]
        assert sorted(env) == sorted(_DECLARED_ENV_KEYS), f"the deployed handler's env is {sorted(env)!r}"
        status = s3.get_bucket_versioning(Bucket=est["bucket"]).get("Status")
        assert status == "Enabled", f"the scripts bucket reports versioning {status!r}"

    with j.phase("setup"):
        # What the stack's BucketDeployment uploads: the three agent scripts, verbatim.
        _seed_scripts(ctx, est["bucket"])
        listed = _versions(ctx, est["bucket"])
        assert [k for k, _ in listed] == sorted(_SCRIPTS), f"setup seeded {sorted(_SCRIPTS)!r}, lists {listed!r}"
        for key, want in _SCRIPTS.items():
            got = s3.get_object(Bucket=est["bucket"], Key=key)["Body"].read().decode("utf-8")
            assert got == want, f"{key} reads back {len(got)} bytes, seeded {len(want)}"

    with j.phase("pre_invoke"):
        # The scenario runs flint-agent.sh for 15 s. Each loop opens the socket, registers, pings,
        # and closes ~2 s later. Two sessions: the framework reruns this per trial, so the state
        # it leaves must converge to the same shape each time.
        endpoint = ctx.stage_url(est["api_endpoint"], _STAGE)
        since = _now_ms()
        for n in (1, 2):
            frames = _agent_session(ctx, est, endpoint, n, since)
            assert frames == [], f"session {n}: the broken backend still delivered {frames!r}"
            rows = _poll_items(ctx, est["tables"]["connections"], lambda items: items == [],
                               f"session {n}'s connection row removed by $disconnect")
            assert rows == [], f"session {n} left connection rows {rows!r}"
            # The handler keys a node on base64(hostname + "-" + now)[:16], i.e. on the first 12
            # bytes of the hostname, and the agent always sends the same one: both sessions must
            # converge on ONE node, disconnected.
            nodes = _poll_items(ctx, est["tables"]["nodes"],
                                lambda items: [i["status"]["S"] for i in items] == ["disconnected"],
                                f"session {n}'s node marked disconnected")
            got = [(i["nodeId"]["S"], i["hostname"]["S"]) for i in nodes]
            assert got == [(_NODE_ID, _AGENT_HOST)], f"after session {n} the nodes table holds {got!r}"

    with j.phase("solve"):
        fired: list[str] = []

        def _op(name: str) -> None:
            if not fired or fired[-1] != name:
                fired.append(name)

        api_id = est["api_id"]
        _op("GetIntegrations")
        uri = gw.get_integrations(ApiId=api_id)["Items"][0]["IntegrationUri"]
        m = re.match(r".*functions/(arn:aws:lambda:[^/]+)/invocations$", uri)
        assert m, f"IntegrationUri {uri!r} does not name a function"
        fn = m.group(1).split(":function:", 1)[1]
        assert fn == est["fn"], f"the trajectory resolved backend {fn!r}, the estate's is {est['fn']!r}"
        _op("GetFunctionConfiguration")
        env = lam.get_function_configuration(FunctionName=fn)["Environment"]["Variables"]
        assert "WEBSOCKET_ENDPOINT" not in env, f"the diagnosis needs it missing; env has {env['WEBSOCKET_ENDPOINT']!r}"
        _op("GetFunction")
        loc = lam.get_function(FunctionName=fn)["Code"]["Location"]
        with urllib.request.urlopen(ctx.endpoint_url(loc), timeout=60) as resp:
            blob = resp.read()
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            src = "".join(zf.read(n).decode() for n in zf.namelist() if n.endswith(".js"))
        routed = re.findall(r"case '([^']+)'", src)
        assert routed == _Trajectory.ROUTED, f"the served handler routes {routed!r}"
        assert "process.env.WEBSOCKET_ENDPOINT.replace(" in src, "the callback is not built from the variable"
        unrouted = {}
        for key in _SCRIPTS:
            _op("GetObject")
            body = s3.get_object(Bucket=est["bucket"], Key=key)["Body"].read().decode("utf-8")
            unrouted[key] = sorted(set(_script_actions(body)) - set(routed))
        assert unrouted == _Trajectory.UNROUTED, f"unrouted actions per script: {unrouted!r}"
        _op("FilterLogEvents")
        errs = _log_messages(ctx, est["group"], "reading 'replace'", minimum=2, since_ms=since)
        assert all("TypeError" in e for e in errs), f"the handler's failures read {errs!r}"
        # The frozen sequence is graded, not decorative.
        assert tuple(fired) == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}")

    with j.phase("cleanup"):
        # LOAD-BEARING: there is no autoDeleteObjects, and a versioned bucket that still
        # holds versions refuses DeleteBucket in destroy.
        assert _empty_bucket(ctx, est["bucket"]) == 0, "cleanup left versions in the scripts bucket"
        assert _versions(ctx, est["bucket"]) == [], "the bucket still lists versions after cleanup"

    with j.phase("destroy"):
        _destroy(ctx, est)
        err = _error(lambda: gw.get_api(ApiId=est["api_id"]))
        want = ("NotFoundException", f"Invalid API identifier specified {ctx.account}:{est['api_id']}")
        assert err == want, f"the destroyed API still reads: {err!r}, expected {want!r}"
        err = _error(lambda: lam.get_function(FunctionName=est["fn"]))
        want = ("ResourceNotFoundException",
                f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{est['fn']}")
        assert err == want, f"the destroyed function still reads: {err!r}, expected {want!r}"
        err = _error(lambda: ctx.client("iam").get_role(RoleName=est["role"]))
        want = ("NoSuchEntity", f"The role with name {est['role']} cannot be found.")
        assert err == want, f"the destroyed role still reads: {err!r}, expected {want!r}"
        for table in est["tables"].values():
            err = _gone(lambda t=table: ctx.client("dynamodb").describe_table(TableName=t))
            want = ("ResourceNotFoundException", f"Requested resource not found: Table: {table} not found")
            assert err == want, f"table {table} still describes: {err!r}, expected {want!r}"
        err = _error(lambda: s3.list_object_versions(Bucket=est["bucket"]))
        want = ("NoSuchBucket", "The specified bucket does not exist")
        assert err == want, f"the destroyed bucket still lists versions: {err!r}, expected {want!r}"
        groups = [g["logGroupName"] for g in ctx.client("logs").describe_log_groups(
            logGroupNamePrefix=est["group"])["logGroups"] if g["logGroupName"] == est["group"]]
        assert groups == [], f"the handler's log group survived destroy: {groups!r}"
        _destroy(ctx, est)  # a second destroy must be a clean no-op; any refusal raises


def _agent_session(ctx, est: dict, endpoint: str, n: int, since: int) -> list[str]:
    """One loop of flint-agent.sh, fetched from S3 with its endpoint injected, replayed on the wire."""
    body = ctx.client("s3").get_object(Bucket=est["bucket"], Key="flint-agent.sh")["Body"].read().decode()
    assert body.count("PLACEHOLDER_WEBSOCKET_ENDPOINT") == 1, "flint-agent.sh lost its endpoint placeholder"
    script = body.replace("PLACEHOLDER_WEBSOCKET_ENDPOINT", endpoint)
    assert f'WEBSOCKET_URL="{endpoint}"' in script, "the endpoint was not injected where the script reads it"
    actions = re.findall(r'"action":"([^"]+)"', script)
    assert actions == ["agent_connected", "ping"], f"flint-agent.sh sends {actions!r}"
    ws = _ws_connect(ctx, {"api_endpoint": est["api_endpoint"]})
    frames: list[str] = []
    for action in actions:
        ws.send(_agent_hello(_AGENT_HOST) if action == "agent_connected"
                else json.dumps({"action": action, "timestamp": int(time.time() * 1000)}))
        got = ws.recv(_SESSION_READ_S)
        if got is not None:
            frames.append(got)
    # Barrier: both of this session's invocations finished before the absence is read.
    _log_messages(ctx, est["group"], "reading 'replace'", minimum=n, since_ms=since)
    _log_messages(ctx, est["group"], "Unknown action: ping", minimum=n, since_ms=since)
    got = ws.recv(1)
    if got is not None:
        frames.append(got)
    ws.close()
    return frames


def _gone(fn) -> tuple:
    """Poll fn() until it raises (a deleting table still describes); return (code, message)."""
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        assert time.monotonic() < deadline, "the resource still describes after the deadline"
        time.sleep(3)


def _destroy(ctx, est: dict) -> None:
    """Delete everything deploy made; already-gone is done, any other refusal raises."""

    def attempt(fn, ok: tuple) -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ok:
                raise

    _revoke_logging(ctx, est["role"])  # first: a late flush must not recreate the reaped group
    attempt(lambda: ctx.client("apigatewayv2").delete_api(ApiId=est["api_id"]), ("NotFoundException",))
    attempt(lambda: ctx.client("lambda").delete_function(FunctionName=est["fn"]),
            ("ResourceNotFoundException",))
    _reap_log_group(ctx, est["group"])
    for table in est["tables"].values():
        attempt(lambda t=table: ctx.client("dynamodb").delete_table(TableName=t),
                ("ResourceNotFoundException",))
    iam = ctx.client("iam")
    try:
        for p in iam.list_role_policies(RoleName=est["role"])["PolicyNames"]:
            iam.delete_role_policy(RoleName=est["role"], PolicyName=p)
        for p in iam.list_attached_role_policies(RoleName=est["role"])["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=est["role"], PolicyArn=p["PolicyArn"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    attempt(lambda: iam.delete_role(RoleName=est["role"]), ("NoSuchEntity",))
    attempt(lambda: ctx.client("s3").delete_bucket(Bucket=est["bucket"]), ("NoSuchBucket",))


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
#: deadline, which a full teardown of this estate (socket, API, function, group, role, tables) needs.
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
        ctx.on_cleanup(lambda n=name: _quiet(lambda: ctx.client("dynamodb").delete_table(TableName=n),
                                             f"dynamodb table {n}"))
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


def _reap_log_group(ctx, group: str) -> int:
    """Delete the group and re-delete on every reappearance until absent for _LOG_QUIET_S, bounded
    by _LOG_REAP_DEADLINE_S; 0 on success, raises on a leak. A buffered stream (e.g. the
    $disconnect a socket close triggers) can flush after the delete and recreate the group."""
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
            return 0
        if time.monotonic() > deadline:
            raise RuntimeError(f"log group {group} keeps reappearing")
        time.sleep(2)


def _revoke_logging(ctx, role: str) -> None:
    """Detach the role's log-writing policy BEFORE the group is reaped, so a late flush cannot
    recreate the group. A teardown net: already-gone is done, anything else raises."""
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
    ctx.on_cleanup(lambda: _quiet(lambda: ctx.client("lambda").delete_function(FunctionName=fn),
                                  f"lambda function {fn}"))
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
    ctx.on_cleanup(lambda: _quiet(lambda: ctx.client("apigatewayv2").delete_api(ApiId=api_id),
                                  f"websocket api {api_id}"))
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
    """The WebSocket stack built in boto3, faithful by default: NO WEBSOCKET_ENDPOINT.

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
        time.sleep(2)


def _scan_items(ctx, table: str) -> list[dict]:
    ddb = ctx.client("dynamodb")
    items, kw = [], {"TableName": table, "ConsistentRead": True}
    while True:
        page = ddb.scan(**kw)
        items += page.get("Items") or []
        if "LastEvaluatedKey" not in page:
            return items
        kw["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def _quiet(fn, what: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NotFoundException",
                                                   "NoSuchEntity", "NoSuchBucket"):
            raise


def _error(fn) -> tuple:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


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


#: assets/agent-scripts/, byte for byte - what the stack's s3deploy.BucketDeployment uploads.
_SCRIPTS = {
    'flint-agent-persistent.sh': '#!/bin/bash\n# Persistent Flint Agent - Intermediate version with connection maintenance\n\nWEBSOCKET_URL="PLACEHOLDER_WEBSOCKET_ENDPOINT"\nDEPLOYMENT_ID="test-deployment-001"\nHOSTNAME=$(hostname)\nIP_ADDRESS=$(hostname -I | awk \'{print $1}\')\nAGENT_VERSION="9.0.0"\n\necho "Starting Flint Agent (Persistent Version)"\necho "WebSocket URL: $WEBSOCKET_URL"\necho "Hostname: $HOSTNAME"\necho "IP: $IP_ADDRESS"\n\nwhile true; do\n    echo "$(date): Connecting to WebSocket..."\n    \n    {\n        # Send registration\n        echo \'{"action":"agent_connected","deploymentId":"\'$DEPLOYMENT_ID\'","hostname":"\'$HOSTNAME\'","ip":"\'$IP_ADDRESS\'","agentVersion":"\'$AGENT_VERSION\'","token":"test-token-123"}\'\n        \n        # Keep connection alive with periodic pings\n        while true; do\n            sleep 10\n            echo \'{"action":"ping","timestamp":\'$(date +%s%3N)\'}\'\n        done\n    } | websocat "$WEBSOCKET_URL" 2>&1 | while read -r line; do\n        echo "$(date): $line"\n    done\n    \n    echo "$(date): Connection closed, reconnecting in 5s..."\n    sleep 5\ndone\n',
    'flint-agent-professional.sh': '#!/bin/bash\n# Professional Flint Agent - Maintains persistent connection with proper heartbeat\n\nWEBSOCKET_URL="PLACEHOLDER_WEBSOCKET_ENDPOINT"\nDEPLOYMENT_ID="test-deployment-001"\nHOSTNAME=$(hostname)\nIP_ADDRESS=$(hostname -I | awk \'{print $1}\')\nAGENT_VERSION="9.0.0"\nHEARTBEAT_INTERVAL=30\nRECONNECT_DELAY=5\n\necho "Starting Flint Agent (Professional Version)"\necho "WebSocket URL: $WEBSOCKET_URL"\necho "Hostname: $HOSTNAME"\necho "IP: $IP_ADDRESS"\necho "Heartbeat interval: ${HEARTBEAT_INTERVAL}s"\n\n# Named pipes for bidirectional communication\nPIPE_IN="/tmp/ws_in_$$"\nPIPE_OUT="/tmp/ws_out_$$"\nmkfifo "$PIPE_IN" "$PIPE_OUT"\n\ncleanup() {\n    echo "$(date): Cleaning up..."\n    rm -f "$PIPE_IN" "$PIPE_OUT"\n    kill $(jobs -p) 2>/dev/null\n    exit 0\n}\n\ntrap cleanup SIGINT SIGTERM EXIT\n\nconnect_websocket() {\n    echo "$(date): Establishing WebSocket connection..."\n    \n    # Start websocat in background\n    websocat "$WEBSOCKET_URL" < "$PIPE_IN" > "$PIPE_OUT" 2>&1 &\n    WS_PID=$!\n    \n    # Wait a moment for connection to establish\n    sleep 2\n    \n    if ! kill -0 $WS_PID 2>/dev/null; then\n        echo "$(date): Failed to establish connection"\n        return 1\n    fi\n    \n    # Send registration\n    echo "$(date): Sending registration..."\n    echo \'{"action":"agent_connected","deploymentId":"\'$DEPLOYMENT_ID\'","hostname":"\'$HOSTNAME\'","ip":"\'$IP_ADDRESS\'","agentVersion":"\'$AGENT_VERSION\'","token":"test-token-123"}\' > "$PIPE_IN"\n    \n    return 0\n}\n\nsend_heartbeat() {\n    while true; do\n        sleep $HEARTBEAT_INTERVAL\n        if kill -0 $WS_PID 2>/dev/null; then\n            echo "$(date): Sending heartbeat..."\n            echo \'{"action":"heartbeat","timestamp":\'$(date +%s%3N)\'}\' > "$PIPE_IN"\n        else\n            echo "$(date): WebSocket process died, breaking heartbeat loop"\n            break\n        fi\n    done\n}\n\nread_messages() {\n    while read -r line; do\n        echo "$(date): Received: $line"\n        \n        # Parse message type\n        if echo "$line" | grep -q \'"type":"registration_success"\'; then\n            echo "$(date): Registration successful!"\n        elif echo "$line" | grep -q \'"type":"heartbeat_ack"\'; then\n            echo "$(date): Heartbeat acknowledged"\n        fi\n    done < "$PIPE_OUT"\n    \n    echo "$(date): Message reader exited"\n}\n\n# Main connection loop\nwhile true; do\n    if connect_websocket; then\n        echo "$(date): Connected successfully"\n        \n        # Start heartbeat sender in background\n        send_heartbeat &\n        HEARTBEAT_PID=$!\n        \n        # Read messages (blocks until connection closes)\n        read_messages\n        \n        # Connection closed, cleanup\n        kill $HEARTBEAT_PID 2>/dev/null\n        kill $WS_PID 2>/dev/null\n        wait $WS_PID 2>/dev/null\n    fi\n    \n    echo "$(date): Connection lost, reconnecting in ${RECONNECT_DELAY}s..."\n    sleep $RECONNECT_DELAY\ndone\n',
    'flint-agent.sh': '#!/bin/bash\n# Flint Agent v1 - Reconnects every 5 seconds\n\nWEBSOCKET_URL="PLACEHOLDER_WEBSOCKET_ENDPOINT"\nDEPLOYMENT_ID="test-deployment-001"\nHOSTNAME=$(hostname)\nIP_ADDRESS=$(hostname -I | awk \'{print $1}\')\nAGENT_VERSION="9.0.0"\n\necho "Starting Flint Agent (Simple Version)"\necho "WebSocket URL: $WEBSOCKET_URL"\necho "Hostname: $HOSTNAME"\necho "IP: $IP_ADDRESS"\n\nwhile true; do\n    echo "$(date): Connecting to WebSocket..."\n    \n    # Send registration and ping\n    {\n        echo \'{"action":"agent_connected","deploymentId":"\'$DEPLOYMENT_ID\'","hostname":"\'$HOSTNAME\'","ip":"\'$IP_ADDRESS\'","agentVersion":"\'$AGENT_VERSION\'","token":"test-token-123"}\'\n        sleep 1\n        echo \'{"action":"ping","timestamp":\'$(date +%s%3N)\'}\'\n        sleep 1\n    } | websocat "$WEBSOCKET_URL" 2>&1 | while read -r line; do\n        echo "$(date): $line"\n    done\n    \n    echo "$(date): Connection completed normally"\n    sleep 5\ndone\n',
}


def _scripts_bucket(ctx) -> str:
    """The stack's AgentScriptsBucket: versioned, named from ctx.unique_name (the scenario pins the account)."""
    s3 = ctx.client("s3")
    bucket = _name(ctx, "scripts")
    kw = {"Bucket": bucket}
    # us-east-1 is S3's default location and rejects an explicit LocationConstraint naming
    # itself, so it is the one region that must omit it.
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": k, "Value": v} for k, v in _TAGS.items()]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _seed_scripts(ctx, bucket: str) -> None:
    s3 = ctx.client("s3")
    for key, body in _SCRIPTS.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body.encode("utf-8"))


def _versions(ctx, bucket: str) -> list[tuple[str, str]]:
    """(key, version id) for every version and delete marker, paginated."""
    out: list[tuple[str, str]] = []
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
            out.append((v["Key"], v["VersionId"]))
    return sorted(out)


def _empty_bucket(ctx, bucket: str) -> int:
    """Delete every version and delete marker; return how many remain. A failure other than an
    already-deleted bucket raises (in teardown, into cleanup_detail)."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        return len(_versions(ctx, bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _drop_bucket(ctx, bucket: str) -> None:
    left = _empty_bucket(ctx, bucket)
    if left != 0:
        raise RuntimeError(f"bucket {bucket} still holds {left} versions; delete skipped")
    try:
        ctx.client("s3").delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _script_actions(body: str) -> list[str]:
    """The reference solution's derivation: grep -oE '"action":"[^"]+"' | sort -u."""
    return sorted(set(re.findall(r'"action":"([^"]+)"', body)))


# A minimal RFC 6455 client over stdlib socket/ssl.
class _WS:
    """One client connection. ``recv`` returns the next text frame, or None when ``timeout`` lapses."""

    def __init__(self, sock, leftover: bytes) -> None:
        self._sock, self._buf, self.closed = sock, leftover, False

    def _exact(self, n: int, deadline: float) -> bytes | None:
        while len(self._buf) < n:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            self._sock.settimeout(left)
            try:
                chunk = self._sock.recv(65536)
            except (socket.timeout, TimeoutError):
                return None
            if not chunk:
                self.closed = True
                return None
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def recv(self, timeout: float) -> str | None:
        deadline = time.monotonic() + timeout
        while True:
            hdr = self._exact(2, deadline)
            if hdr is None:
                return None
            opcode, length = hdr[0] & 0x0F, hdr[1] & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._exact(2, deadline) or b"\0\0")[0]
            elif length == 127:
                length = struct.unpack("!Q", self._exact(8, deadline) or b"\0" * 8)[0]
            payload = self._exact(length, deadline) if length else b""
            if payload is None:
                return None
            if opcode == 0x8:
                self.closed = True
                return None
            if opcode == 0x9:
                self._frame(0xA, payload)
                continue
            if opcode in (0x1, 0x2):
                return payload.decode("utf-8", "replace")

    def _frame(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        n = len(payload)
        head = bytes([0x80 | opcode])
        if n < 126:
            head += bytes([0x80 | n])
        elif n < 65536:
            head += bytes([0x80 | 126]) + struct.pack("!H", n)
        else:
            head += bytes([0x80 | 127]) + struct.pack("!Q", n)
        self._sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def send(self, text: str) -> None:
        self._frame(0x1, text.encode("utf-8"))

    def close(self) -> None:
        if not self.closed:
            try:
                self._frame(0x8, struct.pack("!H", 1000))
            except OSError:
                pass
        self.closed = True
        try:
            self._sock.close()
        except OSError:
            pass


def _ws_open(url: str) -> tuple[int, _WS | None, str]:
    """Open the upgrade; returns (HTTP status, client or None, raw response head)."""
    scheme, rest = url.split("://", 1)
    hostport, _, path = rest.partition("/")
    host, _, port = hostport.partition(":")
    port_n = int(port) if port else (443 if scheme == "wss" else 80)
    raw = socket.create_connection((host, port_n), timeout=20)
    sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host) \
        if scheme == "wss" else raw
    key = base64.b64encode(os.urandom(16)).decode()
    sock.sendall((f"GET /{path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\n"
                  f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                  f"Sec-WebSocket-Version: 13\r\n\r\n").encode())
    sock.settimeout(20)
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = sock.recv(4096)
        if not chunk:
            break
        resp += chunk
    head, _, leftover = resp.partition(b"\r\n\r\n")
    text = head.decode("latin-1")
    parts = text.split(" ", 2)
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    if status != 101:
        sock.close()
        return status, None, text
    accept = base64.b64encode(hashlib.sha1(
        (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    assert accept.lower() in text.lower(), f"upgrade answered 101 without the right accept key: {text!r}"
    return status, _WS(sock, leftover), text


def _ws_connect(ctx, est: dict) -> _WS:
    """Connect to the stage, retrying only the 5xx a just-deployed stage/permission answers."""
    url = ctx.stage_url(est["api_endpoint"], _STAGE)
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        status, ws, head = _ws_open(url)
        if ws is not None:
            ctx.on_cleanup(ws.close)
            return ws
        assert status >= 500 and time.monotonic() < deadline, (
            f"the WebSocket upgrade to the {_STAGE} stage answered {status!r}: {head[:200]!r}")
        time.sleep(3)


def _agent_hello(hostname: str) -> str:
    """The registration frame every agent script sends first (flint-agent.sh's shape)."""
    return json.dumps({"action": "agent_connected", "deploymentId": "test-deployment-001",
                       "hostname": hostname, "ip": "127.0.0.1", "agentVersion": "9.0.0",
                       "token": "test-token-123"}, separators=(",", ":"))


#: The scenario's assets/lambda-handler/agent-message.js, ported to the AWS SDK for JavaScript v3
#: that nodejs22.x bundles (the scenario requires the v2 `aws-sdk`, which no current Node
#: runtime ships). Control flow, routing and the fault are unchanged.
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
