"""vtl-event-invocation-answers-null-while-function-gets-payload."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-event-invocation-answers-null-while-function-gets-payload"
GROUP = "lambda-data-source"
SERVICES = ["appsync", "lambda"]

# Each call leaves the token it was handed under its slot as a tag on the function itself.
_FUNCTION = """
import boto3

def handler(event, context):
    boto3.client("lambda").tag_resource(
        Resource=context.invoked_function_arn, Tags={event["slot"]: event["token"]})
    return "value-from-function"
"""

_SCHEMA = """
type Query { queued(token: String!): String awaited(token: String!): String }
schema { query: Query }
"""

_EVENT_REQUEST = """{
  "version": "2018-05-29",
  "operation": "Invoke",
  "invocationType": "Event",
  "payload": { "slot": "queued", "token": $util.toJson($context.arguments.token) }
}"""

_SYNC_REQUEST = """{
  "version": "2018-05-29",
  "operation": "Invoke",
  "payload": { "slot": "awaited", "token": $util.toJson($context.arguments.token) }
}"""

_RESPONSE = "$util.toJson($context.result)"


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


def _role(ctx, iam, service, action, resource):
    """A role ``service`` may assume that may perform ``action`` on ``resource``; returns its ARN."""
    name = ctx.unique_name("sim2real-xsvc-vtlevt-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    doc = {"Version": "2012-10-17",
           "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}]}
    iam.put_role_policy(RoleName=name, PolicyName="only", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="only"),
                         "NoSuchEntity"))
    return arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL request template with invocationType Event invokes the function asynchronously: the
    field answers null with no error, and the function still receives the template's payload.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-mapping-template-reference-lambda.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    gql = ctx.client("appsync")
    logs = ctx.client("logs")
    mark = {"sim2real": CHECK}

    fn = ctx.unique_name("sim2real-xsvc-vtlevt-")[:64]
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    exec_arn = _role(ctx, iam, "lambda.amazonaws.com", "lambda:TagResource", fn_arn)
    source_arn = _role(ctx, iam, "appsync.amazonaws.com", "lambda:InvokeFunction", fn_arn)

    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Handler="index.handler",
                                Role=exec_arn, Code={"ZipFile": _archive(_FUNCTION)},
                                Timeout=15, Tags=mark)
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

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-vtlevt-"),
                                 authenticationType="API_KEY", tags=mark)["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    status = _until(ctx, lambda: (lambda s: s if s["status"] in ("SUCCESS", "FAILED") else None)(
        gql.get_schema_creation_status(apiId=api_id)), "schema creation finishing")
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"
    key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    gql.create_data_source(apiId=api_id, name="tagger", type="AWS_LAMBDA",
                           serviceRoleArn=source_arn, lambdaConfig={"lambdaFunctionArn": fn_arn})
    for field, request in (("queued", _EVENT_REQUEST), ("awaited", _SYNC_REQUEST)):
        gql.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                            dataSourceName="tagger", requestMappingTemplate=request,
                            responseMappingTemplate=_RESPONSE)
    target, extra = ctx.endpoint_route(api["uris"]["GRAPHQL"])

    def ask(field, token):
        resp = requests.post(target, json={"query": f'{{ {field}(token: "{token}") }}'},
                             timeout=30, verify=ctx.http_verify,
                             headers={"x-api-key": key, **extra})
        assert resp.status_code == 200, f"{field} gave HTTP {resp.status_code}: {resp.text[:300]!r}"
        return resp.json()

    sync_token = uuid.uuid4().hex
    # Retried only until the data source's new role may invoke the function.
    awaited = _until(ctx, lambda: (lambda b: b if (b.get("data") or {}).get("awaited") else None)(
        ask("awaited", sync_token)), "the synchronous field returning the function's value")
    assert awaited == {"data": {"awaited": "value-from-function"}}, (
        f"the synchronous field answered {awaited!r}"
    )

    event_token = uuid.uuid4().hex
    queued = ask("queued", event_token)
    assert queued == {"data": {"queued": None}}, (
        f"the Event field answered {queued!r}, expected null data and no errors"
    )

    def recorded():
        found = lam.list_tags(Resource=fn_arn)["Tags"]
        return found if found.get("queued") == event_token else None

    found = _until(ctx, recorded, "the asynchronous call recording the Event field's token")
    assert found.get("awaited") == sync_token, (
        f"the synchronous call's token was not kept beside the asynchronous one: {found!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
