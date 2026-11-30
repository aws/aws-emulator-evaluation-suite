"""vtl-response-template-shapes-lambda-context-result."""
from __future__ import annotations

import io
import json
import random
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-response-template-shapes-lambda-context-result"
GROUP = "lambda-data-source"
SERVICES = ["appsync", "lambda"]

# The function multiplies the number the request template hands it and reports what it was sent.
_FUNCTION = """
def handler(event, context):
    n = event["n"]
    return {"multiples": [n, n * 2, n * 3], "label": "n=" + str(n), "received": sorted(event)}
"""

_SCHEMA = """
type Query { third(n: Int!): Int summary(n: Int!): String keys(n: Int!): [String] }
schema { query: Query }
"""

_REQUEST = """{
  "version": "2018-05-29",
  "operation": "Invoke",
  "payload": { "n": $util.toJson($context.arguments.n) }
}"""

_RESPONSES = {
    "third": "$util.toJson($context.result.multiples[2])",
    "summary": '$util.toJson("${context.result.label}/$context.result.multiples.size()")',
    "keys": "$util.toJson($context.result.received)",
}


def _gone(undo, *not_found):
    """Cleanup that calls ``undo``; only the listed not-found codes count as already deleted."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _clear_log_group(logs, name, budget_s=120.0):
    """Delete ``name`` until three reads in a row miss it; raise if it keeps reappearing."""
    stop = time.monotonic() + budget_s
    misses = 0
    while misses < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(2)


def _until(ctx, probe, what, cap=120.0):
    """Return ``probe()``'s first truthy value; raise naming ``what`` and the last value."""
    left = ctx.time_left()
    stop = time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 30)))
    seen = None
    while True:
        seen = probe()
        if seen:
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what} never held; last value {seen!r}")
        time.sleep(2)


def _archive(source):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return data.getvalue()


def _trusting(ctx, iam, service, statement=None):
    """A role ``service`` may assume, with an optional inline statement; returns its ARN."""
    name = ctx.unique_name("sim2real-xsvc-vtlres-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statement is None:
        return arn
    doc = {"Version": "2012-10-17", "Statement": [statement]}
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                         "NoSuchEntity"))
    return arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL response template on a Lambda data source reads the function's return value through
    $context.result: indexing, interpolation and size() over it shape each field's answer.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-mapping-template-reference-lambda.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    gql = ctx.client("appsync")
    logs = ctx.client("logs")
    mark = {"sim2real": CHECK}

    fn = ctx.unique_name("sim2real-xsvc-vtlres-")[:64]
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    exec_arn = _trusting(ctx, iam, "lambda.amazonaws.com")
    source_arn = _trusting(ctx, iam, "appsync.amazonaws.com", {
        "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn})

    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Handler="index.handler",
                                Role=exec_arn, Code={"ZipFile": _archive(_FUNCTION)},
                                Timeout=10, Tags=mark)
            break
        except ClientError as exc:
            # A just-created role is refused until Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=fn),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-vtlres-"),
                                 authenticationType="API_KEY", tags=mark)["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    status = _until(ctx, lambda: (lambda s: s if s["status"] in ("SUCCESS", "FAILED") else None)(
        gql.get_schema_creation_status(apiId=api_id)), "schema creation finishing")
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"
    key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    gql.create_data_source(apiId=api_id, name="multiplier", type="AWS_LAMBDA",
                           serviceRoleArn=source_arn, lambdaConfig={"lambdaFunctionArn": fn_arn})
    for field, response in _RESPONSES.items():
        gql.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                            dataSourceName="multiplier", requestMappingTemplate=_REQUEST,
                            responseMappingTemplate=response)

    n = random.SystemRandom().randint(1000, 9999)
    target, extra = ctx.endpoint_route(api["uris"]["GRAPHQL"])
    query = f"{{ third(n: {n}) summary(n: {n}) keys(n: {n}) }}"

    def answered():
        resp = requests.post(target, json={"query": query}, timeout=30, verify=ctx.http_verify,
                             headers={"x-api-key": key, **extra})
        body = resp.json() if resp.status_code == 200 else None
        return body if body and (body.get("data") or {}).get("third") is not None else None

    # Retried only until the data source's new role may invoke the function.
    body = _until(ctx, answered, "the three fields resolving through the function")
    assert "errors" not in body, f"the query reported errors: {body!r}"
    data = body["data"]
    assert data["third"] == 3 * n, f"third(n: {n}) answered {data['third']!r}, expected {3 * n}"
    assert data["summary"] == f"n={n}/3", (
        f"summary(n: {n}) answered {data['summary']!r}, expected {f'n={n}/3'!r}"
    )
    assert data["keys"] == ["n"], (
        f"the function was handed the keys {data['keys']!r}; the request template's payload is {{n}}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
