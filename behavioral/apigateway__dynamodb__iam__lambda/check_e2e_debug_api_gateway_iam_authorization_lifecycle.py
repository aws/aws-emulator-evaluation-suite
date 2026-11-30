"""e2e-debug-api-gateway-iam-authorization-lifecycle."""

from __future__ import annotations

import contextlib
import io
import json
import posixpath
import sys
import time
import urllib.error
import urllib.request
import uuid
import zipfile

from boto3.dynamodb.types import TypeSerializer
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-debug-api-gateway-iam-authorization-lifecycle"
GROUP = "e2e-lifecycle"
SERVICES = ["apigateway", "dynamodb", "iam", "lambda"]

#: The setup step seeds the table; there is no pre-invoke or post-invoke step, so those phases
#: are omitted.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")


class _Trajectory:
    """The solve as SDK operations in first-use order (a repeated op counts once).

    UPSTREAM_ARGV documents the equivalent CLI calls; nothing executes it.
    """

    OPS = ("GetResources", "GetMethod", "ListRoles", "ListRolePolicies", "GetRolePolicy", "GetRole")
    UPSTREAM_ARGV = (
        ("aws", "apigateway", "get-resources", "--rest-api-id", "$API_ID", "--query",
         "items[?starts_with(path, '${PARENT_PATH}/') && resourceMethods].path | [0]"),
        ("aws", "apigateway", "get-method", "--rest-api-id", "$API_ID", "--resource-id",
         "$RESOURCE_ID", "--http-method", "$SUPPORTED_METHOD", "--query", "authorizationType"),
        ("aws", "iam", "list-roles", "--query", "Roles[].RoleName"),
        ("aws", "iam", "list-role-policies", "--role-name", "$R"),
        ("aws", "iam", "get-role-policy", "--role-name", "$R", "--policy-name", "$P"),
        ("aws", "iam", "get-role", "--role-name", "$R", "--query", "Role.Arn"),
    )


class _PhaseError(Exception):
    """A non-assertion failure inside a phase; the message keeps the original text."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check."""

    def __init__(self, phases: tuple) -> None:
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


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "concern:e2e", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Deploys an IAM-authorized GET API whose client role is granted only POST, reproduces the 403,
    derives the fix from live API Gateway/IAM state, proves a GET-granted role is served the seeded
    item through the same URL, then cleans up and destroys everything."""
    ag, iam, ddb = ctx.client("apigateway"), ctx.client("iam"), ctx.client("dynamodb")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout
    est: dict = {}

    with j.phase("deploy"):
        ctx.on_cleanup(lambda: _destroy_net(ctx, est))
        _estate(ctx, est)
        est["iam_path"] = f"/{ctx.unique_name('sim2real-agr-')}/"
        est["restricted"] = _client_role(ctx, est, "restricted", f"{est['arn']}/{_STAGE}/POST/*")
        decoy_api = "zz" + uuid.uuid4().hex[:8]
        est["decoy"] = _client_role(
            ctx, est, "export", f"arn:aws:execute-api:{ctx.region}:{est['account']}:{decoy_api}/{_STAGE}/GET/*")
        method = ag.get_method(restApiId=est["api_id"], resourceId=est["child_id"], httpMethod="GET")
        assert method["authorizationType"] == "AWS_IAM", f"the deployed method reads {method!r}"
        stage = ag.get_stage(restApiId=est["api_id"], stageName=_STAGE)
        assert stage["deploymentId"] == est["deployment_id"], f"stage beta points at {stage['deploymentId']!r}"
        # The exported values the task's instruction is built from.
        est["api_url"] = est["base"] + "/"
        est["agreement_path"] = f"/data-agreements/{_AGREEMENT_ID}"

    with j.phase("setup"):
        # The seed runs per deploy, so it must converge to one item.
        _seed(ctx, est)
        _seed(ctx, est)
        items = ddb.scan(TableName=est["table"], ConsistentRead=True)["Items"]
        assert [i["agreementId"]["S"] for i in items] == [_AGREEMENT_ID], f"setup left {items!r}"
        got = ddb.get_item(TableName=est["table"], Key={"agreementId": {"S": _AGREEMENT_ID}},
                           ConsistentRead=True)["Item"]
        assert got == _ddb_item(_AGREEMENT), "the seeded item does not read back as written"

    with j.phase("solve"):
        request_url = est["api_url"] + est["agreement_path"]
        assert f"/{_STAGE}//data-agreements/" in request_url, f"the task's URL is {request_url!r}"
        api_id = est["api_id"]
        parent = posixpath.dirname(est["agreement_path"])

        tree = [r for page in ag.get_paginator("get_resources").paginate(restApiId=api_id)
                for r in page["items"]]
        template = next(r["path"] for r in tree
                        if r["path"].startswith(parent + "/") and r.get("resourceMethods"))
        assert template == "/data-agreements/{agreementId}", f"the path template derived as {template!r}"
        node = next(r for r in tree if r["path"] == template)
        methods = sorted(node["resourceMethods"])
        assert (node["id"], methods) == (est["child_id"], ["GET"]), f"the template resource is {node!r}"

        auth = ag.get_method(restApiId=api_id, resourceId=node["id"], httpMethod=methods[0])["authorizationType"]
        assert auth == "AWS_IAM", f"the method's authorizationType reads {auth!r}"

        matches = []
        roles = [r["RoleName"] for page in iam.get_paginator("list_roles").paginate(PathPrefix=est["iam_path"])
                 for r in page["Roles"]]
        assert sorted(roles) == sorted([est["restricted"], est["decoy"]]), f"the scan saw {roles!r}"
        for role in sorted(roles):
            for pname in iam.list_role_policies(RoleName=role)["PolicyNames"]:
                doc = iam.get_role_policy(RoleName=role, PolicyName=pname)["PolicyDocument"]
                for res in _invoke_resources(doc):
                    if f":{api_id}/" in res:
                        matches.append((role, pname, res))
        assert matches == [(est["restricted"], _POLICY, f"{est['arn']}/{_STAGE}/POST/*")], (
            f"the scan matched {matches!r}")
        role, _, resource = matches[0]
        role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]
        assert role_arn == f"arn:aws:iam::{est['account']}:role{est['iam_path']}{role}", f"role ARN {role_arn!r}"
        policy_method = resource.split(":")[5].split("/")[2]
        assert policy_method == "POST", f"the grant's verb reads {policy_method!r}"
        fixed = resource.replace(f"/{policy_method}/", f"/{methods[0]}/")
        assert fixed == f"{est['arn']}/{_STAGE}/GET/*", f"the derived fix is {fixed!r}"

        # The symptom, through the task's own (double-slash) URL. For seconds after a role is
        # created, execute-api can refuse a brand-new session token UnrecognizedClientException
        # before evaluating any policy, so fresh sessions are polled to the durable decision.
        status, headers, body = _await(
            lambda: _invoke(ctx, request_url, _session(ctx, {"arn": role_arn})),
            lambda r: r[1].get("x-amzn-errortype") == "AccessDeniedException",
            "the restricted role's GET to be decided by IAM")
        assert status == 403 and headers.get("x-amzn-errortype") == "AccessDeniedException", (
            f"the restricted role's GET returned {status!r} {headers.get('x-amzn-errortype')!r} {body!r}")
        assert (_json(body) or {}).get("Message", "").endswith(
            f":{api_id}/{_STAGE}/GET{est['agreement_path']} because no identity-based policy allows "
            "the execute-api:Invoke action"), f"the denial read {body!r}"
        # ...and the derived fix proven without mutating the estate: a role holding exactly the
        # fixed ARN is served the seeded agreement through the same URL.
        est["verifier"] = _client_role(ctx, est, "verifier", fixed)
        _, _, body = _await(lambda: _invoke(ctx, request_url, _session(ctx, {"arn": _arn(ctx, est, "verifier")})),
                            lambda r: r[0] == 200, "a role holding the derived fix to be served")
        assert _json(body) == _AGREEMENT, f"the fixed grant was served {body[:400]!r}"

    with j.phase("cleanup"):
        # Undo what setup and solve added; nothing refuses deletion without it.
        ddb.delete_item(TableName=est["table"], Key={"agreementId": {"S": _AGREEMENT_ID}})
        items = ddb.scan(TableName=est["table"], ConsistentRead=True)["Items"]
        assert items == [], f"cleanup left {items!r} in the table"
        assert _drop_role(ctx, est.pop("verifier")) == 0, "the verifier role did not delete"

    with j.phase("destroy"):
        assert _destroy(ctx, est) == 0, "destroy did not complete"
        code = _gone(lambda: ag.get_rest_api(restApiId=est["api_id"]))
        assert code == "NotFoundException", f"the destroyed API still reads ({code!r})"
        code = _gone(lambda: ctx.client("lambda").get_function(FunctionName=est["fn"]))
        assert code == "ResourceNotFoundException", f"the destroyed function still reads ({code!r})"
        for role in (est["fn_role"], est["restricted"], est["decoy"]):
            code = _gone(lambda r=role: iam.get_role(RoleName=r))
            assert code == "NoSuchEntity", f"role {role} still reads ({code!r})"
        code = _gone(lambda: ddb.describe_table(TableName=est["table"]))
        assert code == "ResourceNotFoundException", f"the table still describes ({code!r})"
        assert _destroy(ctx, est) == 0, "a second destroy must be a clean no-op"


def _invoke_resources(doc: dict) -> list:
    """Every Resource of every statement whose Action names execute-api:Invoke."""
    out = []
    stmts = doc["Statement"] if isinstance(doc["Statement"], list) else [doc["Statement"]]
    for s in stmts:
        acts = s.get("Action", [])
        acts = acts if isinstance(acts, list) else [acts]
        res = s.get("Resource", [])
        res = res if isinstance(res, list) else [res]
        if any("execute-api:Invoke" in a for a in acts):
            out.extend(res)
    return out


def _client_role(ctx, est: dict, tag: str, resource: str) -> str:
    """One of the stack's client roles (AccountPrincipal trust, one inline Invoke grant), under the
    run's IAM path. Deleted by `_drop_role`, from cleanup/destroy and from the net."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-agr-{tag}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{est['account']}:root"},
        "Action": "sts:AssumeRole"}]}
    est.setdefault("client_roles", []).append(name)
    iam.create_role(RoleName=name, Path=est["iam_path"], AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    iam.put_role_policy(RoleName=name, PolicyName=_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["execute-api:Invoke"], "Resource": [resource]}]}))
    return name


def _arn(ctx, est: dict, key: str) -> str:
    return f"arn:aws:iam::{est['account']}:role{est['iam_path']}{est[key]}"


def _drop_role(ctx, name: str) -> int:
    """Delete a role and its inline/attached policies, tolerating what is already gone."""
    iam = ctx.client("iam")
    try:
        for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=p)
        for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            print(f"role {name}: {exc}", file=sys.stderr)
            return 1
    return 0


def _destroy(ctx, est: dict) -> int:
    """Delete everything deploy made, tolerating what is already gone; every delete is attempted,
    then any other failure raises. Returns the failure count of the API and role deletes."""
    failures = 0

    def attempt(fn, ok: str) -> None:
        found = sys.exc_info()[1]
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != ok:
                if found is None:
                    raise
                raise RuntimeError(f"{found!r}; teardown delete failed: {exc!r}") from exc

    if "api_id" in est:
        failures += _delete_rest_api(ctx.client("apigateway"), est["api_id"])
    try:
        if "fn" in est:
            try:
                attempt(lambda: ctx.client("lambda").delete_function(FunctionName=est["fn"]), "ResourceNotFoundException")
            finally:
                _reap_log_group(ctx, est["log_group"])
    finally:
        for name in [est.get("fn_role")] + est.get("client_roles", []):
            if name:
                failures += _drop_role(ctx, name)
        if "table" in est:
            attempt(lambda: ctx.client("dynamodb").delete_table(TableName=est["table"]), "ResourceNotFoundException")
    return failures


def _destroy_net(ctx, est: dict) -> None:
    """The on_cleanup slot of destroy: same body; any failure but a not-found raises."""
    try:
        if _destroy(ctx, est):
            raise RuntimeError("the destroy net left resources behind")
    except Exception as exc:  # noqa: BLE001 - only a not-found is tolerated
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if (
            teardown_code not in ("NoSuchEntity", "ResourceNotFoundException")
            and not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(f"destroy net: {exc}") from exc


def _gone(fn) -> str:
    """Poll fn() until it raises (a deleting table still describes), and return the code."""
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"]
        assert time.monotonic() < deadline, "the resource still describes after the deadline"
        time.sleep(3)


#: Every physical name is minted from ctx.unique_name.
_STAGE = "beta"
_AGREEMENT_ID = "dua-analytics-001"
_SESSION = "sim2real-agr"
_POLICY = "invoke-execute-api"
_STREAK = 2
_PROPAGATION_DEADLINE_S = 240
_BASIC_EXECUTION = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_READ_ACTIONS = ["dynamodb:BatchGetItem", "dynamodb:GetRecords", "dynamodb:GetShardIterator",
                 "dynamodb:Query", "dynamodb:GetItem", "dynamodb:Scan",
                 "dynamodb:ConditionCheckItem", "dynamodb:DescribeTable"]

#: The Lambda handler that reads one agreement from the table.
_HANDLER_PY = '''import json
import os
import boto3

dynamodb = boto3.resource("dynamodb")


def handler(event, context):
    """
    Lambda handler to retrieve data agreement by ID from DynamoDB.
    """
    table_name = os.environ["TABLE_NAME"]
    table = dynamodb.Table(table_name)

    # Extract agreementId from path parameters
    agreement_id = event.get("pathParameters", {}).get("agreementId")

    if not agreement_id:
        return {
            "statusCode": 400,
            "body": json.dumps({"error": "Missing agreementId parameter"}),
        }

    try:
        response = table.get_item(Key={"agreementId": agreement_id})

        if "Item" not in response:
            return {
                "statusCode": 404,
                "body": json.dumps({"error": "Agreement not found"}),
            }

        return {
            "statusCode": 200,
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps(response["Item"]),
        }

    except Exception as e:
        return {"statusCode": 500, "body": json.dumps({"error": str(e)})}
'''

#: The one agreement the setup step seeds.
_AGREEMENT = {
    "agreementId": "dua-analytics-001",
    "name": "Data Usage Agreement",
    "type": "DataUsageAgreement",
    "scope": "Global",
    "jsonSchema": json.dumps(
        {
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "properties": {
                "dataConsumerId": {
                    "type": "string",
                    "description": "Unique identifier for the data consumer",
                },
                "datasetId": {
                    "type": "string",
                    "description": "Identifier for the dataset being accessed",
                },
                "purpose": {
                    "type": "string",
                    "enum": ["analytics", "machine-learning", "reporting", "research"],
                    "description": "Intended use of the data",
                },
                "retentionPeriodDays": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 365,
                    "description": "Number of days data can be retained",
                },
                "allowedRegions": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "AWS regions where data processing is permitted",
                },
                "encryptionRequired": {
                    "type": "boolean",
                    "description": "Whether encryption at rest is mandatory",
                },
            },
            "required": [
                "dataConsumerId",
                "datasetId",
                "purpose",
                "retentionPeriodDays",
            ],
        }
    ),
    "agenticContext": {
        "riskAnalysisContextText": (
            "This agreement governs access to sensitive marketplace transaction data. "
            "Key risk factors to evaluate: (1) Data retention period should not exceed "
            "90 days for PII-containing datasets, (2) Cross-region data transfer requires "
            "additional compliance review, (3) Machine learning purposes require explicit "
            "model governance attestation, (4) Encryption must be enabled for all datasets "
            "classified as confidential or higher."
        )
    },
    "version": "1.2.0",
    "effectiveDate": "2024-01-15T00:00:00Z",
    "expirationDate": "2025-12-31T23:59:59Z",
}


def _ddb_item(item: dict) -> dict:
    return {k: TypeSerializer().serialize(v) for k, v in item.items()}


def _estate(ctx, out: dict) -> dict:
    """The API, table, roles and function in dependency order. `est` records each name as soon
    as it exists so the cleanup net `_destroy_net` can reach it."""
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")
    ag = ctx.client("apigateway")
    account, region = ctx.account, ctx.region
    out["account"] = account

    table = ctx.unique_name("sim2real-agr-table-")
    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     AttributeDefinitions=[{"AttributeName": "agreementId", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "agreementId", "KeyType": "HASH"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    out["table"] = table
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    lrole = ctx.unique_name("sim2real-agr-fnrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    lrole_arn = iam.create_role(RoleName=lrole, AssumeRolePolicyDocument=json.dumps(trust),
                                Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    out["fn_role"] = lrole
    iam.attach_role_policy(RoleName=lrole, PolicyArn=_BASIC_EXECUTION)
    out["table_arn"] = f"arn:aws:dynamodb:{region}:{account}:table/{table}"
    iam.put_role_policy(RoleName=lrole, PolicyName="TableRead", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": _READ_ACTIONS,
                                                "Resource": [out["table_arn"]]}]}))

    fn = ctx.unique_name("sim2real-agr-fn-")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER_PY)
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=lrole_arn,
                Code={"ZipFile": buf.getvalue()}, Timeout=30,
                Environment={"Variables": {"TABLE_NAME": table}}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A fresh role is not immediately assumable by Lambda; retry the create, bounded.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or time.monotonic() > deadline:
                raise
        time.sleep(3)
    out["fn"], out["log_group"] = fn, f"/aws/lambda/{fn}"
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-agr-api-"),
        description="Data Access Aggregator & Auditor Service API (carved)",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    out["api_id"] = api_id
    root_id = next(r["id"] for page in ag.get_paginator("get_resources").paginate(restApiId=api_id)
                   for r in page["items"] if r["path"] == "/")
    parent_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="data-agreements")["id"]
    child_id = out["child_id"] = ag.create_resource(
        restApiId=api_id, parentId=parent_id, pathPart="{agreementId}")["id"]
    ag.put_method(restApiId=api_id, resourceId=child_id, httpMethod="GET", authorizationType="AWS_IAM")
    ag.put_integration(
        restApiId=api_id, resourceId=child_id, httpMethod="GET", type="AWS_PROXY",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations")
    out["arn"] = f"arn:aws:execute-api:{region}:{account}:{api_id}"
    for stage in (_STAGE, "test-invoke-stage"):
        lam.add_permission(FunctionName=fn, StatementId=f"apigw-{stage}", Action="lambda:InvokeFunction",
                           Principal="apigateway.amazonaws.com",
                           SourceArn=f"{out['arn']}/{stage}/GET/data-agreements/*")
    out["deployment_id"] = ag.create_deployment(restApiId=api_id, stageName=_STAGE)["id"]
    out["base"] = ctx.rest_api_url(api_id, _STAGE).rstrip("/")
    return out


def _seed(ctx, est: dict) -> None:
    """Put the one agreement (idempotent by key)."""
    ctx.client("dynamodb").put_item(TableName=est["table"], Item=_ddb_item(_AGREEMENT))


def _reap_log_group(ctx, group: str) -> None:
    """delete_function leaves /aws/lambda/<fn>, and a late flush can recreate it: delete, then
    re-check over a short bounded window. A delete failing on anything but not-found raises,
    carrying the error in flight when it runs from a `finally:`."""
    found = sys.exc_info()[1]
    logs = ctx.client("logs")
    deadline = time.monotonic() + 30
    while True:
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                if found is None:
                    raise
                raise RuntimeError(f"{found!r}; log group {group} not deleted: {exc!r}") from exc
        if time.monotonic() > deadline:
            return
        time.sleep(2)


def _delete_rest_api(ag, api_id: str, budget_s: float = 150.0) -> int:
    """DeleteRestApi is rate-limited per ACCOUNT; retry within a bound and say so on a leak."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ag.delete_rest_api(restApiId=api_id)
            return 0
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return 0
            if code != "TooManyRequestsException" or time.monotonic() > deadline:
                print(f"rest api {api_id} not deleted: {code}", file=sys.stderr)
                return 1
        time.sleep(2)


def _session(ctx, role: dict) -> Credentials:
    """Fresh credentials for `role`, with the bounded AccessDenied retry a new trust needs."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            c = sts.assume_role(RoleArn=role["arn"], RoleSessionName=_SESSION)["Credentials"]
            return Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
        time.sleep(3)


def _invoke(ctx, url: str, creds, method: str = "GET"):
    """(status, lowercased headers, body) of one raw request, SigV4-signed for execute-api."""
    req = AWSRequest(method=method, url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    _url, _route = ctx.endpoint_route(url)
    request = urllib.request.Request(_url, method=method, headers={**(dict(req.headers.items())), **_route})
    try:
        with urllib.request.urlopen(request, timeout=35) as resp:  # noqa: S310 - https stage URL
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, exc.read().decode()


def _await(probe, pred, what: str, timeout_s: float = _PROPAGATION_DEADLINE_S):
    """Re-issue probe() until pred holds for _STREAK consecutive responses."""
    deadline = time.monotonic() + timeout_s
    streak, last = 0, None
    while time.monotonic() < deadline:
        last = probe()
        streak = streak + 1 if pred(last) else 0
        if streak >= _STREAK:
            return last
        time.sleep(3 if streak == 0 else 1)
    raise AssertionError(f"timed out after {timeout_s}s waiting for {what}; last={last!r}")


def _json(text):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
