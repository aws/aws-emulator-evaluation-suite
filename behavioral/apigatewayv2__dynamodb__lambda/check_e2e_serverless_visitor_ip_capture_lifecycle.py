"""e2e-serverless-visitor-ip-capture-lifecycle."""

from __future__ import annotations

import contextlib
import io
import ipaddress
import json
import sys
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from datetime import datetime
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-serverless-visitor-ip-capture-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: The SUBJECT services; cloudformation, iam, sts and logs are infrastructure, not under test.
SERVICES = ["apigatewayv2", "dynamodb", "lambda"]

#: Four phases: the task builds its whole estate from nothing, so there is no setup or invoke phase.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "agent-mutation-role" / "template.json"

#: A freshly created execute-api host can take minutes to resolve; a shorter window would grade a
#: correct API as unreachable.
_ROUND_DEADLINE_S = 600

#: The route the reference script creates, and the path segment its resource-policy SourceArn scopes to.
_ROUTE_KEY = "GET /capture"
_ROUTE_PATH = "capture"


class _Trajectory:
    """The fixed solve sequence, as SDK operations, first-issue order.

    The argv is kept for reference and never executed.
    """

    OPS = (
        ("dynamodb", "CreateTable"),
        ("dynamodb", "DescribeTable"),
        ("iam", "CreateRole"),
        ("iam", "AttachRolePolicy"),
        ("iam", "PutRolePolicy"),
        ("lambda", "CreateFunction"),
        ("lambda", "GetFunctionConfiguration"),
        ("apigatewayv2", "CreateApi"),
        ("apigatewayv2", "CreateIntegration"),
        ("apigatewayv2", "CreateRoute"),
        ("apigatewayv2", "CreateStage"),
        ("lambda", "AddPermission"),
    )

    ARGV_PROVENANCE = (
        "aws dynamodb create-table --attribute-definitions AttributeName=id,AttributeType=S "
        "--key-schema AttributeName=id,KeyType=HASH --billing-mode PAY_PER_REQUEST",
        "aws dynamodb wait table-exists",
        "aws iam create-role --assume-role-policy-document <lambda trust>",
        "aws iam attach-role-policy --policy-arn .../service-role/AWSLambdaBasicExecutionRole",
        "aws iam put-role-policy --policy-name dynamodb-write-policy <PutItem on the table ARN>",
        "aws lambda create-function --runtime python3.12 --handler lambda_function.lambda_handler "
        "--timeout 10 --memory-size 128",
        "aws lambda wait function-active-v2",
        "aws apigatewayv2 create-api --protocol-type HTTP",
        "aws apigatewayv2 create-integration --integration-type AWS_PROXY --payload-format-version 2.0",
        "aws apigatewayv2 create-route --route-key 'GET /capture'",
        "aws apigatewayv2 create-stage --stage-name '$default' --auto-deploy",
        "aws lambda add-permission --principal apigateway.amazonaws.com "
        "--source-arn arn:aws:execute-api:<region>:<account>:<api>/*/*/capture",
    )

    #: The handler the reference script writes, verbatim; `${TABLE}` is the heredoc substitution
    #: the reference script performs, done here with the per-run table name.
    HANDLER_SRC = '''import json, uuid, boto3
from datetime import datetime, timezone

table = boto3.resource("dynamodb").Table("${TABLE}")

def lambda_handler(event, context):
    ip = None
    rc = event.get("requestContext", {})
    if "http" in rc:
        ip = rc["http"].get("sourceIp")
    elif "identity" in rc:
        ip = rc["identity"].get("sourceIp")
    if not ip:
        headers = event.get("headers", {}) or {}
        ip = (headers.get("x-forwarded-for", "").split(",")[0].strip() or headers.get("x-real-ip"))
    ip = ip or "unknown"
    ts = datetime.now(timezone.utc).isoformat()
    rid = str(uuid.uuid4())
    table.put_item(Item={"id": rid, "ip_address": ip, "timestamp": ts})
    return {"statusCode": 200, "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"message": "IP address recorded", "ip": ip, "timestamp": ts, "id": rid})}
'''


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "concern:e2e",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A CloudFormation agent role builds an HTTP API -> Lambda -> DynamoDB pipeline whose unsigned
    GET stores the caller's sourceIp, one row per request (unrouted paths write nothing); cleanup
    leaves no API, function, log group, role or table, and destroy releases the role."""
    trajectory = _Trajectory
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    names = {
        "table": ctx.unique_name("sim2real-scn-visitor-ip-log-"),
        "function": ctx.unique_name("sim2real-scn-visitor-ip-capture-"),
        "role": ctx.unique_name("sim2real-scn-visitor-ip-lambda-role-"),
        "api": ctx.unique_name("sim2real-scn-visitor-ip-api-"),
    }

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        assert est["role_name"] == est["role_param"], (
            f"the stack output names role {est['role_name']!r}, the parameter was {est['role_param']!r}"
        )
        trust = ctx.client("iam").get_role(RoleName=est["role_name"])["Role"]["AssumeRolePolicyDocument"]
        principals = [s.get("Principal", {}).get("AWS") for s in trust["Statement"]]
        assert principals == [f"arn:aws:iam::{ctx.account}:root"], (
            f"the agent role must be trusted by the account (AccountPrincipal), trust names {principals!r}"
        )
        creds = _assume_when_ready(ctx, est["role_arn"])
        who = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]
        assert f":assumed-role/{est['role_name']}/" in who, (
            f"the solve session must run AS the deployed agent role; STS reports {who!r}"
        )
        _agent_permissions_effective(ctx, creds)

    with j.phase("solve"):
        made = _Made(ctx, names)
        ctx.on_cleanup(made.net)  # cleanup net, registered BEFORE anything is created
        out, fired = _solve(ctx, creds, names, made)
        # The frozen sequence was sufficient, and nothing outside it was needed.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )

        # The serverless resources exist, read as the verifier identity, not the agent.
        lam, ddb, gw = (ctx.client(s) for s in ("lambda", "dynamodb", "apigatewayv2"))
        cfg = lam.get_function(FunctionName=out["function"])["Configuration"]
        assert (cfg["Runtime"], cfg["Handler"], cfg["Role"]) == (
            "python3.12", "lambda_function.lambda_handler", out["role_arn"]), (
            f"the function reports {(cfg['Runtime'], cfg['Handler'], cfg['Role'])!r}"
        )
        tdesc = ddb.describe_table(TableName=out["table"])["Table"]
        assert tdesc["KeySchema"] == [{"AttributeName": "id", "KeyType": "HASH"}], (
            f"the table's key schema is {tdesc['KeySchema']!r}"
        )
        assert tdesc["BillingModeSummary"]["BillingMode"] == "PAY_PER_REQUEST", (
            f"the table bills {tdesc.get('BillingModeSummary')!r}"
        )
        api = gw.get_api(ApiId=out["api_id"])
        assert (api["ProtocolType"], api["Name"]) == ("HTTP", names["api"]), (
            f"the API reports {(api['ProtocolType'], api['Name'])!r}"
        )
        routes = gw.get_routes(ApiId=out["api_id"])["Items"]
        assert [(r["RouteKey"], r["Target"]) for r in routes] == [
            (_ROUTE_KEY, f"integrations/{out['integration_id']}")], (
            f"the API's routes are {[(r['RouteKey'], r.get('Target')) for r in routes]!r}"
        )
        integ = gw.get_integration(ApiId=out["api_id"], IntegrationId=out["integration_id"])
        assert (integ["IntegrationType"], integ["PayloadFormatVersion"], integ["IntegrationUri"]) == (
            "AWS_PROXY", "2.0", out["function_arn"]), (
            f"the integration reports {(integ['IntegrationType'], integ['PayloadFormatVersion'], integ['IntegrationUri'])!r}"
        )

        # End to end: a raw, unsigned GET on the stage URL writes to the table.
        # Polled to the first 200 -- DNS for a fresh execute-api host, the auto-deploy, and the invoke
        # grant all propagate. A non-200 attempt never reached put_item (it is the handler's last
        # statement before return), so the row count after the first 200 is exactly one.
        base = ctx.stage_url(api["ApiEndpoint"], "$default")
        url = f"{base}/{_ROUTE_PATH}"
        status, payload = _poll(
            lambda: _http_get(url), lambda r: r[0] == 200,
            timeout_s=_budget_s(ctx, _ROUND_DEADLINE_S), interval_s=1.5, description=f"GET {url} returns 200",
            ctx=ctx)
        first = _assert_capture(ctx, out["table"], payload)
        rows = _scan(ctx, out["table"])
        assert [r["id"]["S"] for r in rows] == [first["id"]], (
            f"one GET must land exactly one row, keyed by the id the response returned "
            f"({first['id']!r}); the table holds {rows!r}"
        )

        # A second request derives a SECOND row: the handler mints a fresh id per invocation, so a
        # target that replays a cached response, or upserts on a fixed key, holds one row here.
        status, payload = _http_get(url)
        assert status == 200, f"the second GET {url} returned {status}: {payload!r}"
        second = _assert_capture(ctx, out["table"], payload)
        assert second["id"] != first["id"], f"two requests returned the same id {first['id']!r}"
        ids = sorted(r["id"]["S"] for r in _scan(ctx, out["table"]))
        assert ids == sorted([first["id"], second["id"]]), (
            f"two GETs must land exactly their two rows; the table holds ids {ids!r}"
        )

        # The sharp negative, opened only after the pipeline is proven live: an HTTP API with no
        # `$default` route answers an unmatched path itself -- 404, the integration never invoked,
        # so nothing is written.
        status, payload = _http_get(f"{base}/not-{_ROUTE_PATH}")
        assert status == 404, f"an unrouted GET must be 404 from the API itself, got {status}: {payload!r}"
        assert json.loads(payload) == {"message": "Not Found"}, f"the unrouted 404 body is {payload!r}"
        after = sorted(r["id"]["S"] for r in _scan(ctx, out["table"]))
        assert after == ids, f"an unrouted GET wrote to the table: {ids!r} became {after!r}"

    with j.phase("cleanup"):
        # The framework's teardown of what the agent built, as the verifier identity. COSMETIC with
        # respect to destroy (the stack holds only the agent role), but graded: every resource the
        # call sequence made must be gone as its owning service sees it.
        left = made.drop_all()
        assert left == {}, f"cleanup could not remove {left!r}"
        fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{out['function']}"
        assert _absence(lambda: gw.get_api(ApiId=out["api_id"])) == (
            "NotFoundException", f"Invalid API identifier specified {ctx.account}:{out['api_id']}"
        ), f"API {out['api_id']} still resolves after cleanup"
        assert _absence(lambda: lam.get_function(FunctionName=out["function"])) == (
            "ResourceNotFoundException", f"Function not found: {fn_arn}"
        ), f"function {out['function']} still resolves after cleanup"
        assert _absence(lambda: ctx.client("iam").get_role(RoleName=names["role"])) == (
            "NoSuchEntity", f"The role with name {names['role']} cannot be found."
        ), f"execution role {names['role']} still resolves after cleanup"
        assert _absence(lambda: ddb.describe_table(TableName=out["table"])) == (
            "ResourceNotFoundException", f"Requested resource not found: Table: {out['table']} not found"
        ), f"table {out['table']} still resolves after cleanup"
        assert _log_groups(ctx, out["function"]) == [], (
            f"/aws/lambda/{out['function']} reappeared after the reap window"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # CloudFormation's own guarantee, against the stack NAME (the StackId form still describes).
        code = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} (got {code!r})"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check (rides in the message)."""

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
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition", ctx=None):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    if ctx is not None and _budget_spent(ctx):
        raise TimeoutError(f"{description}: the run budget ended first; not graded")
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" while the resource is still there."""
    return _absence(fn)[0]


def _absence(fn) -> tuple[str, str]:
    """The (code, message) fn() raises, or ("<succeeded>", "") while the resource is still there."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return "<succeeded>", ""


def _error_code(exc) -> str:
    return getattr(exc, "response", {}).get("Error", {}).get("Code", "")


def _http_get(url: str) -> tuple[int, str]:
    """An unsigned GET. A 4xx/5xx is a status; an unresolvable host is status 0."""
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method="GET"), timeout=30) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except (urllib.error.URLError, OSError) as exc:
        return 0, f"{type(exc).__name__}: {exc}"


def _assert_capture(ctx, table: str, payload: str) -> dict:
    """The response is the handler's, and the row it names holds exactly what it returned."""
    body = json.loads(payload)
    assert body.get("message") == "IP address recorded", f"the GET body is not the handler's: {body!r}"
    # The handler reads requestContext.http.sourceIp first and only falls back to headers, then to
    # "unknown": a parseable, specified address means the 2.0 proxy event carried the caller's IP.
    ip = ipaddress.ip_address(body["ip"])
    assert not ip.is_unspecified, f"the proxy event carried no source IP: {body['ip']!r}"
    assert str(uuid.UUID(body["id"])) == body["id"], f"the handler's id is not a uuid4: {body['id']!r}"
    assert datetime.fromisoformat(body["timestamp"]).utcoffset().total_seconds() == 0, (
        f"the handler's timestamp is not UTC ISO-8601: {body['timestamp']!r}"
    )
    item = ctx.client("dynamodb").get_item(
        TableName=table, Key={"id": {"S": body["id"]}}, ConsistentRead=True).get("Item")
    assert item == {"id": {"S": body["id"]}, "ip_address": {"S": body["ip"]},
                    "timestamp": {"S": body["timestamp"]}}, (
        f"the row for id {body['id']!r} must hold the ip and timestamp the API returned; got {item!r}"
    )
    return body


def _scan(ctx, table: str) -> list[dict]:
    """Every item, paginated and consistent -- one Scan page is not the table."""
    items: list[dict] = []
    kwargs: dict = {"TableName": table, "ConsistentRead": True}
    ddb = ctx.client("dynamodb")
    while True:
        resp = ddb.scan(**kwargs)
        items.extend(resp.get("Items") or [])
        if "LastEvaluatedKey" not in resp:
            return items
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx) -> dict:
    """Apply the agent-role template; the delete is registered BEFORE the create."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2e-visitorip-")
    role = ctx.unique_name("sim2real-scn-agent-admin-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net below stays a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=300.0, interval_s=1.5, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {stack} delete raised {type(exc).__name__}: {exc}"
                ) from exc
            return
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "RoleName", "ParameterValue": role}],
        Capabilities=["CAPABILITY_NAMED_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "GONE"),
        timeout_s=_budget_s(ctx, 300.0), interval_s=1.5,
        description=f"stack {stack} reached a terminal state", ctx=ctx)
    assert status == "CREATE_COMPLETE", f"stack {stack} reached {status!r}, not CREATE_COMPLETE"
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "role_param": role, "role_name": outs.get("AgentRoleName", ""),
            "role_arn": outs.get("AgentRoleArn", ""), "destroy": _delete}


def _assume_when_ready(ctx, role_arn: str) -> dict:
    """AssumeRole, retrying only the fresh-role AccessDenied (IAM propagation has no API to poll)."""
    sts = ctx.client("sts")
    deadline, last = time.monotonic() + 120.0, None
    while time.monotonic() < deadline:
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-agent",
                                DurationSeconds=3600)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except Exception as exc:  # noqa: BLE001 - only AccessDenied is retried
            if _error_code(exc) != "AccessDenied":
                raise
            last = exc
        time.sleep(1.5)
    raise AssertionError(f"the deployed agent role never became assumable within 120s: {last}")


def _agent_permissions_effective(ctx, creds: dict) -> None:
    """A barrier, not a grade: the role's inline policy propagates after the role itself, and a
    first CreateTable refused AccessDenied would otherwise read as a fidelity failure of solve."""
    probes = (
        lambda: ctx.client("dynamodb", creds=creds).list_tables(Limit=1),
        lambda: ctx.client("lambda", creds=creds).list_functions(MaxItems=1),
        lambda: ctx.client("apigatewayv2", creds=creds).get_apis(MaxResults="1"),
    )
    deadline, last = time.monotonic() + 120.0, None
    while time.monotonic() < deadline:
        try:
            for p in probes:
                p()
            return
        except Exception as exc:  # noqa: BLE001 - only an authorization refusal is retried
            if "AccessDenied" not in _error_code(exc) and _error_code(exc) != "UnrecognizedClientException":
                raise
            last = exc
        time.sleep(1.5)
    raise AssertionError(f"the agent role's policy never became effective within 120s: {last}")


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", source)
    return buf.getvalue()


def _solve(ctx, creds: dict, names: dict, made: "_Made") -> tuple[dict, tuple]:
    """Replay the fixed call sequence AS THE AGENT ROLE; return (what it made, the ops it fired)."""
    ddb = ctx.client("dynamodb", creds=creds)
    iam = ctx.client("iam", creds=creds)
    lam = ctx.client("lambda", creds=creds)
    gw = ctx.client("apigatewayv2", creds=creds)
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    region, account = ctx.region, ctx.account
    table, fn, role = names["table"], names["function"], names["role"]

    op("dynamodb", "CreateTable")
    ddb.create_table(
        TableName=table, AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}], BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    made.track("table")
    op("dynamodb", "DescribeTable")
    _poll(lambda: ddb.describe_table(TableName=table)["Table"]["TableStatus"], lambda s: s == "ACTIVE",
          timeout_s=180.0, interval_s=3.0, description=f"table {table} ACTIVE")

    op("iam", "CreateRole")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    made.track("role")
    op("iam", "AttachRolePolicy")
    iam.attach_role_policy(RoleName=role,
                           PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole")
    op("iam", "PutRolePolicy")
    iam.put_role_policy(RoleName=role, PolicyName="dynamodb-write-policy", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:PutItem"],
            "Resource": f"arn:aws:dynamodb:{region}:{account}:table/{table}"}]}))

    # The scenario's `sleep 15` before create-function, replaced by retrying the specific refusal.
    op("lambda", "CreateFunction")
    made.track("function")  # tracked before the create: the reap of its log group must be armed
    code = _zip(_Trajectory.HANDLER_SRC.replace("${TABLE}", table))
    deadline, last = time.monotonic() + 120.0, None
    while True:
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.12", Role=role_arn,
                                Handler="lambda_function.lambda_handler", Code={"ZipFile": code},
                                Timeout=10, MemorySize=128, Tags={"sim2real": CHECK})
            break
        except lam.exceptions.InvalidParameterValueException as exc:
            if "cannot be assumed" not in str(exc) or time.monotonic() > deadline:
                raise
            last = exc
        time.sleep(1.5)
    del last
    op("lambda", "GetFunctionConfiguration")
    fcfg = _poll(lambda: lam.get_function_configuration(FunctionName=fn),
                 lambda c: c["State"] in ("Active", "Failed"), timeout_s=180.0, interval_s=3.0,
                 description=f"function {fn} leaves Pending")
    assert fcfg["State"] == "Active", f"function {fn} reached {fcfg['State']!r}: {fcfg.get('StateReason')!r}"
    fn_arn = fcfg["FunctionArn"]

    op("apigatewayv2", "CreateApi")
    api_id = gw.create_api(Name=names["api"], ProtocolType="HTTP", Tags={"sim2real": CHECK})["ApiId"]
    made.api_id = api_id
    op("apigatewayv2", "CreateIntegration")
    integ_id = gw.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=fn_arn,
                                     PayloadFormatVersion="2.0")["IntegrationId"]
    op("apigatewayv2", "CreateRoute")
    gw.create_route(ApiId=api_id, RouteKey=_ROUTE_KEY, Target=f"integrations/{integ_id}")
    op("apigatewayv2", "CreateStage")
    gw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    op("lambda", "AddPermission")
    lam.add_permission(FunctionName=fn, StatementId="apigateway-invoke", Action="lambda:InvokeFunction",
                       Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:aws:execute-api:{region}:{account}:{api_id}/*/*/{_ROUTE_PATH}")

    return ({"table": table, "function": fn, "function_arn": fn_arn, "role_arn": role_arn,
             "api_id": api_id, "integration_id": integ_id}, tuple(fired))


def _log_groups(ctx, fn: str) -> list[str]:
    prefix = f"/aws/lambda/{fn}"
    groups = ctx.client("logs").describe_log_groups(logGroupNamePrefix=prefix).get("logGroups") or []
    return [g["logGroupName"] for g in groups if g["logGroupName"] == prefix]


class _Made:
    """What the call sequence made, and the ONE function that removes it (graded + net call sites)."""

    def __init__(self, ctx, names: dict) -> None:
        self.ctx, self.names, self.kinds, self.api_id = ctx, names, [], None
        self._left: dict | None = None

    def track(self, kind: str) -> None:
        self.kinds.append(kind)

    def net(self) -> None:
        try:
            left = self.drop_all()
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"cleanup raised {type(exc).__name__}: {exc}") from exc
        if left:
            raise RuntimeError(f"cleanup left {left!r}")

    def drop_all(self) -> dict:
        """Idempotent-once by state. Returns {what: why} for everything still present."""
        if self._left is not None:
            return self._left
        ctx, n, left = self.ctx, self.names, {}
        if self.api_id:
            left |= self._try("api", lambda: ctx.client("apigatewayv2").delete_api(ApiId=self.api_id),
                              "NotFoundException")
        if "function" in self.kinds:
            left |= self._try("function", lambda: ctx.client("lambda").delete_function(
                FunctionName=n["function"]), "ResourceNotFoundException")
        if "role" in self.kinds:
            left |= self._try("role", lambda: _delete_role(ctx, n["role"]), "NoSuchEntity")
        if "table" in self.kinds:
            left |= self._try("table", lambda: ctx.client("dynamodb").delete_table(
                TableName=n["table"]), "ResourceNotFoundException")
            try:
                _poll(lambda: _absent_code(lambda: ctx.client("dynamodb").describe_table(
                    TableName=n["table"])), lambda c: c == "ResourceNotFoundException",
                    timeout_s=180.0, interval_s=3.0, description=f"table {n['table']} gone")
            except AssertionError as exc:
                left["table"] = str(exc)
        # Last, so a late log flush during the deletes above cannot recreate the group afterwards.
        if "function" in self.kinds and not self._reap_log_group(n["function"]):
            left["log_group"] = f"/aws/lambda/{n['function']} kept reappearing"
        self._left = left
        return left

    @staticmethod
    def _try(kind: str, fn, gone_code: str) -> dict:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            if _error_code(exc) != gone_code:
                return {kind: f"{type(exc).__name__}: {exc}"}
        return {}

    def _reap_log_group(self, fn: str) -> bool:
        """delete_function does not remove /aws/lambda/<fn>, and a late flush can recreate it: delete,
        then watch for reappearance over a bounded window, re-deleting each time."""
        logs, name = self.ctx.client("logs"), f"/aws/lambda/{fn}"
        deadline, quiet_since = time.monotonic() + 120.0, None
        while time.monotonic() < deadline:
            if _log_groups(self.ctx, fn):
                quiet_since = None
                with contextlib.suppress(logs.exceptions.ResourceNotFoundException):
                    logs.delete_log_group(logGroupName=name)
            elif quiet_since is None:
                quiet_since = time.monotonic()
            elif time.monotonic() - quiet_since >= 15.0:
                return True
            time.sleep(1.0)
        return not _log_groups(self.ctx, fn)


def _delete_role(ctx, role: str) -> None:
    iam = ctx.client("iam")
    for p in iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]:
        iam.detach_role_policy(RoleName=role, PolicyArn=p["PolicyArn"])
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
