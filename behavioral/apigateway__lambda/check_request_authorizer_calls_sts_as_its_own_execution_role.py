"""request-authorizer-calls-sts-as-its-own-execution-role."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-authorizer-calls-sts-as-its-own-execution-role"
GROUP = "lambda-authorizer"
SERVICES = ["apigateway", "lambda"]

_LAMBDA_PRINCIPAL_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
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

# The authorizer asks STS who it is, using only the credentials its execution role supplies,
# and names that identity as the principal of the Allow policy it returns.
_AUTHORIZER_SOURCE = """
import boto3


def handler(event, context):
    caller = boto3.client("sts").get_caller_identity()["Arn"]
    kind, _, rest = caller.split(":", 5)[5].partition("/")
    return {
        "principalId": kind + "/" + rest,
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "execute-api:Invoke",
                           "Resource": event["methodArn"]}],
        },
        "context": {"probe": event["headers"].get("X-Probe", "")},
    }
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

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


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("authz.py", _AUTHORIZER_SOURCE)
    return buf.getvalue()


def _authorizer_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-authsts-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_LAMBDA_PRINCIPAL_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def remove() -> None:
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_LOG_WRITE_POLICY),
                  "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(remove)
    iam.put_role_policy(RoleName=name, PolicyName=_LOG_WRITE_POLICY,
                        PolicyDocument=_log_write_policy(ctx, arn))
    return name


def _authorizer_function(ctx, lam, name: str, role_arn: str) -> str:
    # The role must propagate before Lambda can assume it; until then the create is refused.
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="authz.handler",
                Code={"ZipFile": _bundle()}, Timeout=20, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _discard_api(ag, api_id: str) -> None:
    # DeleteRestApi has a low account rate; retry TooManyRequests a bounded number of times.
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt * 2, 30))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Lambda REQUEST authorizer that calls another AWS service does so with its execution
    role's credentials: STS names that role's session, which becomes the returned principal.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-use-lambda-authorizer.html
    """
    ag = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = _authorizer_role(ctx, iam)
    role_arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]
    fn = ctx.unique_name("sim2real-authsts-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _authorizer_function(ctx, lam, fn, role_arn)

    api = ag.create_rest_api(
        name=ctx.unique_name("sim2real-authsts-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    ctx.on_cleanup(lambda: _discard_api(ag, api_id))
    authorizer_id = ag.create_authorizer(
        restApiId=api_id, name="sts-identity", type="REQUEST",
        authorizerUri=(f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                       f"{fn_arn}/invocations"),
        identitySource="method.request.header.X-Probe",
        authorizerResultTtlInSeconds=0,
    )["id"]
    lam.add_permission(
        FunctionName=fn, StatementId="apigateway-authorizer-sts", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/authorizers/{authorizer_id}",
    )

    probe = ctx.unique_name("probe-")
    result = ag.test_invoke_authorizer(
        restApiId=api_id, authorizerId=authorizer_id,
        headers={"X-Probe": probe}, pathWithQueryString="/",
    )
    assert "principalId" in result, (
        f"the authorizer test returned no principal; its log ends {result.get('log', '')[-400:]!r}")
    assert result["principalId"] == f"assumed-role/{role_name}/{fn}", (
        f"STS, called from the authorizer, named principal {result['principalId']!r}; expected the "
        f"execution role's session for the function")

    statements = json.loads(result["policy"])["Statement"]
    assert [s["Effect"] for s in statements] == ["Allow"], (
        f"the returned policy has effects {[s['Effect'] for s in statements]!r}")
    resource = statements[0]["Resource"]
    resources = resource if isinstance(resource, list) else [resource]
    assert resources == [f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/ESTestInvoke-stage/GET/"], (
        f"the authorizer's policy names resources {len(resources)} long; expected the test "
        f"invocation's method ARN, got {resources!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
