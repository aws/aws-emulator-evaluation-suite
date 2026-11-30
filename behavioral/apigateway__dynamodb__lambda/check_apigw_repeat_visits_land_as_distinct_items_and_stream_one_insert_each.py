"""apigw-repeat-visits-land-as-distinct-items-and-stream-one-insert-each."""

from __future__ import annotations

import io
import json
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apigw-repeat-visits-land-as-distinct-items-and-stream-one-insert-each"
GROUP = "serverless-ingest"
SERVICES = ["apigateway", "dynamodb", "lambda"]

_HANDLER = """
import datetime
import json
import os

import boto3


def handler(event, context):
    ip = ((event.get("requestContext") or {}).get("identity") or {}).get("sourceIp") or "0.0.0.0"
    stamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    boto3.client("dynamodb").put_item(
        TableName=os.environ["VISITOR_TABLE"],
        Item={"ip": {"S": ip}, "seen_at": {"S": stamp}, "path": {"S": event.get("path", "?")}},
    )
    return {"statusCode": 200, "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"ip": ip, "seen_at": stamp})}
"""


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:eventing", "concern:e2e",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Two signed GETs through an AWS_PROXY stage land two distinct items for the caller's IP, and
    the table's NEW_AND_OLD_IMAGES stream carries exactly one INSERT per visit, with no OldImage:
    a stream consumer counting visits must see each write once, never as an overwrite.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-visits-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "ip", "AttributeType": "S"},
                              {"AttributeName": "seen_at", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "ip", "KeyType": "HASH"},
                   {"AttributeName": "seen_at", "KeyType": "RANGE"}],
        BillingMode="PAY_PER_REQUEST", Tags=[{"Key": "sim2real", "Value": CHECK}],
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"})
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    stream_arn = _poll(lambda: ddb.describe_table(TableName=table)["Table"],
                       lambda d: d["TableStatus"] == "ACTIVE", timeout_s=180.0,
                       description="the table reaches ACTIVE")["LatestStreamArn"]

    fn, fn_arn = _function(ctx, table)
    url = _api(ctx, fn, fn_arn)
    creds = _caller_credentials(ctx)
    visits = []
    for _ in range(2):
        status, payload = _poll(lambda: _signed_get(ctx, url, creds), lambda r: r[0] == 200,
                                timeout_s=600.0, interval_s=5.0,
                                description="the stage answers 200 (DNS, deployment, cold start)")
        visits.append(json.loads(payload))
    ips = {v["ip"] for v in visits}
    assert len(ips) == 1 and "0.0.0.0" not in ips, f"the visits reported caller IPs {sorted(ips)!r}"
    ip = ips.pop()
    keys = sorted((v["ip"], v["seen_at"]) for v in visits)
    assert keys[0] != keys[1], f"the two visits returned the same key {keys[0]!r}"

    items = ddb.query(TableName=table, KeyConditionExpression="ip = :ip",
                      ExpressionAttributeValues={":ip": {"S": ip}}, ConsistentRead=True)["Items"]
    stored = sorted((i["ip"]["S"], i["seen_at"]["S"]) for i in items)
    assert stored == keys, f"the table holds {len(stored)} items for the caller, expected the 2 returned"

    records = _poll(lambda: _stream_records(ctx, stream_arn), lambda rs: len(rs) >= 2,
                    timeout_s=120.0, interval_s=3.0, description="two stream records")
    got = sorted((r["eventName"], r["dynamodb"]["Keys"]["ip"]["S"], r["dynamodb"]["Keys"]["seen_at"]["S"])
                 for r in records)
    want = sorted(("INSERT", k[0], k[1]) for k in keys)
    assert got == want, f"the stream carries {got!r}, expected one INSERT per visit {want!r}"
    old = [r for r in records if "OldImage" in r["dynamodb"]]
    assert old == [], f"{len(old)} INSERT record(s) carry an OldImage"
    paths = sorted(r["dynamodb"]["NewImage"]["path"]["S"] for r in records)
    assert paths == ["/visit", "/visit"], f"the stream's NewImage paths are {paths!r}"


# ===== helpers =====
def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; raise on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}"[:900])


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _role(ctx) -> str:
    """An execution role that may log and write items."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-visits-role-")
    arn = iam.create_role(RoleName=name, Tags=[{"Key": "sim2real", "Value": CHECK}],
                          AssumeRolePolicyDocument=json.dumps({
                              "Version": "2012-10-17",
                              "Statement": [{"Effect": "Allow",
                                             "Principal": {"Service": "lambda.amazonaws.com"},
                                             "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    basic = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=name, PolicyArn=basic)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=basic),
                             "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="ddb", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:PutItem"], "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="ddb"),
                             "NoSuchEntity"))
    return arn


def _function(ctx, table: str) -> tuple:
    """The visitor function, created once its fresh role is assumable by Lambda."""
    lam = ctx.client("lambda")
    role = _role(ctx)
    name = ctx.unique_name("sim2real-visits-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{name}"))
    deadline = time.monotonic() + 120.0
    while True:
        try:
            lam.create_function(FunctionName=name, Runtime="python3.12", Role=role,
                                Handler="index.handler", Code={"ZipFile": _zip(_HANDLER)},
                                Timeout=30, Environment={"Variables": {"VISITOR_TABLE": table}},
                                Tags={"sim2real": CHECK})
            break
        except lam.exceptions.InvalidParameterValueException as exc:
            if "cannot be assumed" not in str(exc) or time.monotonic() > deadline:
                raise
            time.sleep(3.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return name, lam.get_function_configuration(FunctionName=name)["FunctionArn"]


def _api(ctx, fn: str, fn_arn: str) -> str:
    """GET /visit (AWS_IAM) proxied to the function, deployed to stage prod; returns its URL."""
    ag = ctx.client("apigateway")
    api = ag.create_rest_api(name=ctx.unique_name("sim2real-visits-api-"),
                             endpointConfiguration={"types": ["REGIONAL"]},
                             tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _delete_rest_api(ag, api))
    root = next(r["id"] for r in ag.get_resources(restApiId=api)["items"] if r["path"] == "/")
    resource = ag.create_resource(restApiId=api, parentId=root, pathPart="visit")["id"]
    ag.put_method(restApiId=api, resourceId=resource, httpMethod="GET", authorizationType="AWS_IAM")
    ag.put_integration(
        restApiId=api, resourceId=resource, httpMethod="GET", type="AWS_PROXY",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations")
    ctx.client("lambda").add_permission(
        FunctionName=fn, StatementId="apigw-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api}/*/GET/visit")
    ag.create_deployment(restApiId=api, stageName="prod")
    return f"{ctx.rest_api_url(api, 'prod').rstrip('/')}/visit"


def _delete_rest_api(ag, api_id: str, budget_s: float = 150.0) -> None:
    """DeleteRestApi is rate-limited per account: retry that refusal only; any other failure raises."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or time.monotonic() > deadline:
                raise
        time.sleep(10)


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group `name` until `reads` consecutive reads find it absent; raise otherwise."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            _teardown(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _caller_credentials(ctx):
    """The run's credentials, through the one sanctioned seam."""
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "ctx.subprocess_env() carried no credentials to sign with"
    return Credentials(akid, secret, env.get("AWS_SESSION_TOKEN"))


def _ssl_context(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    import ssl

    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_get(ctx, url: str, creds) -> tuple:
    """(status, body) of one GET SigV4-signed for execute-api; a transport error is status 0."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    request = urllib.request.Request(url, method="GET", headers=dict(req.headers.items()))
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=_ssl_context(ctx.http_verify)))
    try:
        with opener.open(request, timeout=40) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except urllib.error.URLError as exc:
        return 0, f"{type(exc).__name__}: {exc}"


def _stream_records(ctx, stream_arn: str) -> list:
    """Every record on every shard of the stream, read from TRIM_HORIZON."""
    streams = ctx.client("dynamodbstreams")
    shards = streams.describe_stream(StreamArn=stream_arn)["StreamDescription"]["Shards"]
    records = []
    for shard in shards:
        it = streams.get_shard_iterator(StreamArn=stream_arn, ShardId=shard["ShardId"],
                                        ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
        for _ in range(10):
            if not it:
                break
            page = streams.get_records(ShardIterator=it)
            records.extend(page["Records"])
            if not page["Records"]:
                break
            it = page.get("NextShardIterator")
    return records


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
