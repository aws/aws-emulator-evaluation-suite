"""apigw-proxy-invoke-denied-without-lambda-resource-policy-for-that-path."""

from __future__ import annotations

import io
import json
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apigw-proxy-invoke-denied-without-lambda-resource-policy-for-that-path"
GROUP = "serverless-ingest"
SERVICES = ["apigateway", "dynamodb", "lambda"]

_HANDLER = """
import datetime
import json
import os

import boto3


def handler(event, context):
    table = os.environ["VISITOR_TABLE"]
    path = event.get("path", "?")
    stamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    boto3.client("dynamodb").put_item(
        TableName=table, Item={"path": {"S": path}, "seen_at": {"S": stamp}}
    )
    return {
        "statusCode": 200,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps({"path": path}),
    }
"""


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:e2e", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Two GET paths on one API proxy one Lambda, but its resource policy permits only /allowed:
    /denied is refused and writes nothing to DynamoDB while /allowed delivers, and adding the
    missing permission makes /denied start working."""
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")
    ag = ctx.client("apigateway")

    table = ctx.unique_name("sim2real-scn-pathacl-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "path", "AttributeType": "S"},
            {"AttributeName": "seen_at", "AttributeType": "S"},
        ],
        KeySchema=[
            {"AttributeName": "path", "KeyType": "HASH"},
            {"AttributeName": "seen_at", "KeyType": "RANGE"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_table(ctx, table))
    _poll_until(
        lambda: ddb.describe_table(TableName=table)["Table"]["TableStatus"],
        lambda s: s == "ACTIVE",
        timeout_s=180.0,
        interval_s=3.0,
        description=f"table {table} reaches ACTIVE",
    )

    role_arn = _make_role(ctx)
    fn = ctx.unique_name("sim2real-scn-pathfn-")
    _create_function_when_role_assumable(
        lam,
        FunctionName=fn,
        Runtime="python3.12",
        Role=role_arn,
        Handler="index.handler",
        Code={"ZipFile": _zip(_HANDLER)},
        Timeout=30,
        Environment={"Variables": {"VISITOR_TABLE": table}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _delete_function(ctx, fn))
    _poll_until(
        lambda: lam.get_function(FunctionName=fn)["Configuration"]["State"],
        lambda s: s == "Active",
        timeout_s=180.0,
        interval_s=3.0,
        description=f"function {fn} reaches Active",
    )
    fn_arn = lam.get_function_configuration(FunctionName=fn)["FunctionArn"]

    api = ag.create_rest_api(
        name=ctx.unique_name("sim2real-scn-pathapi-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _delete_rest_api(ctx, api))
    root = [r for r in ag.get_resources(restApiId=api)["items"] if r["path"] == "/"][0]["id"]
    account = ctx.account

    # --- BOTH paths are provisioned identically, BEFORE anything is invoked. That is what makes the
    #     control a barrier rather than a second experiment.
    for part in ("allowed", "denied"):
        rid = ag.create_resource(restApiId=api, parentId=root, pathPart=part)["id"]
        ag.put_method(restApiId=api, resourceId=rid, httpMethod="GET", authorizationType="NONE")
        ag.put_integration(
            restApiId=api,
            resourceId=rid,
            httpMethod="GET",
            type="AWS_PROXY",
            integrationHttpMethod="POST",
            uri=(
                f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                f"{fn_arn}/invocations"
            ),
        )

    # --- break exactly one thing: the resource policy names /allowed only.
    lam.add_permission(
        FunctionName=fn,
        StatementId="apigw-allowed",
        Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{account}:{api}/*/GET/allowed",
    )
    stage = "prod"
    ag.create_deployment(restApiId=api, stageName=stage)
    base = ctx.rest_api_url(api, stage)

    policy = json.loads(lam.get_policy(FunctionName=fn)["Policy"])
    sids = sorted(s["Sid"] for s in policy["Statement"])
    assert sids == ["apigw-allowed"], (
        f"the function's resource policy must hold exactly the one statement, holds {sids!r}"
    )

    # --- the barrier: the permitted path works, so propagation, cold start and the role are
    #     settled for the DENIED request too. The deadline is long because a freshly created
    #     regional execute-api host can stay NXDOMAIN for over 180 s.
    status, body = _poll_until(
        lambda: _http_get(f"{base}/allowed"),
        lambda r: r[0] == 200,
        timeout_s=600.0,
        interval_s=5.0,
        description=f"GET {base}/allowed returns 200",
    )
    assert status == 200, f"the permitted path returned {status}: {body!r}"
    assert _poll_paths(ddb, table, ["/allowed"]) == ["/allowed"], (
        f"the permitted GET should have written exactly /allowed, table holds "
        f"{_paths(ddb, table)!r}"
    )

    # --- N further good-side deliveries, so a sustained working control sits alongside the silence.
    for _ in range(2):
        again_status, again_body = _http_get(f"{base}/allowed")
        assert again_status == 200, (
            f"the permitted path stopped working mid-check ({again_status}): {again_body!r}"
        )

    # --- the claim: the unpermitted path is refused and writes nothing.
    denied_status, denied_body = _http_get(f"{base}/denied")
    assert denied_status == 500, (
        f"GET {base}/denied must fail with 500 because the resource policy does not cover that path; "
        f"got {denied_status} {denied_body!r}"
    )
    # Scan is eventually consistent: wait for all three control writes to be visible, so the
    # absence of /denied below is bounded by the same read that shows the control delivered.
    paths = _poll_until(
        lambda: _paths(ddb, table),
        lambda got: got.count("/allowed") >= 3,
        timeout_s=60.0,
        interval_s=2.0,
        description=f"{table} shows the three control writes",
    )
    assert "/denied" not in paths, (
        f"the refused request still reached the handler: the table holds {paths!r}"
    )
    assert paths.count("/allowed") == 3, (
        f"the control path must have delivered all three times while the denied path delivered none; "
        f"table holds {paths!r}"
    )

    # --- repair the ONE broken thing and require the same path to start working. Without this a
    #     typo in the URL would also have "passed".
    lam.add_permission(
        FunctionName=fn,
        StatementId="apigw-denied-repaired",
        Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{account}:{api}/*/GET/denied",
    )
    repaired_status, repaired_body = _poll_until(
        lambda: _http_get(f"{base}/denied"),
        lambda r: r[0] == 200,
        timeout_s=600.0,
        interval_s=5.0,
        description=f"GET {base}/denied returns 200 once the policy covers it",
    )
    assert repaired_status == 200, (
        f"after adding the statement for /denied the same URL still returns {repaired_status}: "
        f"{repaired_body!r} -- so the path was never reachable and the negative above proved nothing"
    )
    assert "/denied" in _paths(ddb, table), (
        f"the repaired path returned 200 but wrote nothing: table holds {_paths(ddb, table)!r}"
    )


def _http_get(url: str) -> tuple[int, str]:
    """An unsigned HTTPS GET. Returns (status, body); a 4xx/5xx is a status, not an exception."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=40) as resp:  # noqa: S310 - https, our own api
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except urllib.error.URLError as exc:
        return 0, f"{type(exc).__name__}: {exc}"


def _zip(source: str) -> bytes:
    """A deployment package built in memory, so no asset upload and no bootstrap bucket."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _make_role(ctx) -> str:
    """An execution role that may write DynamoDB and log.

    No API reports that a policy has become effective: create_function retries while the role is not
    yet assumable. The bounded retry on the control GET is what makes the check correct.
    """
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-scn-pathrole-")
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, role))
    iam.attach_role_policy(
        RoleName=role,
        PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    )
    iam.put_role_policy(
        RoleName=role,
        PolicyName="ddb",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": ["dynamodb:PutItem"], "Resource": "*"}],
            }
        ),
    )
    return arn


def _paths(ddb, table: str) -> list[str]:
    """Every stored path value, paginated -- one Scan page is not the table."""
    out: list[str] = []
    kwargs: dict = {"TableName": table, "ProjectionExpression": "#p", "ExpressionAttributeNames": {"#p": "path"}}
    while True:
        resp = ddb.scan(**kwargs)
        out.extend(i["path"]["S"] for i in resp.get("Items") or [])
        if "LastEvaluatedKey" not in resp:
            return sorted(out)
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


def _poll_paths(ddb, table: str, expected: list[str]) -> list[str]:
    """Poll to the expected path list: Scan is eventually consistent on real AWS."""
    return _poll_until(
        lambda: _paths(ddb, table),
        lambda got: got == expected,
        timeout_s=60.0,
        interval_s=2.0,
        description=f"{table} holds paths {expected!r}",
    )



def _create_function_when_role_assumable(lam, **kwargs) -> None:
    """create_function, retrying only while Lambda refuses the fresh role as not yet assumable.

    IAM propagation has no API to poll; Lambda's `InvalidParameterValueException: The role defined
    for the function cannot be assumed by Lambda` is the observable condition, so the wait is here.
    """
    deadline = time.monotonic() + 120.0
    last = None
    while time.monotonic() < deadline:
        try:
            lam.create_function(**kwargs)
            return
        except lam.exceptions.InvalidParameterValueException as exc:
            if "cannot be assumed" not in str(exc):
                raise
            last = exc
        time.sleep(3.0)
    raise AssertionError(f"the role never became assumable by Lambda within 120s: {last}")


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _delete_table(ctx, table: str) -> None:
    """Teardown; a failure RAISES so the leak is reported."""
    ctx.client("dynamodb").delete_table(TableName=table)


def _delete_rest_api(ctx, api: str) -> None:
    ctx.client("apigateway").delete_rest_api(restApiId=api)


def _delete_function(ctx, fn: str) -> None:
    ctx.client("lambda").delete_function(FunctionName=fn)
    try:
        ctx.client("logs").delete_log_group(logGroupName=f"/aws/lambda/{fn}")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
            raise


def _delete_role(ctx, role: str) -> None:
    iam = ctx.client("iam")
    for policy in iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]:
        iam.detach_role_policy(RoleName=role, PolicyArn=policy["PolicyArn"])
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
