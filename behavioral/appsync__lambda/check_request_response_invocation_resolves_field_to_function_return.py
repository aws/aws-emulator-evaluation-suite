"""request-response-invocation-resolves-field-to-function-return."""
from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-response-invocation-resolves-field-to-function-return"
GROUP = "invocation"
SERVICES = ["appsync", "lambda"]

SCHEMA = """schema { query: Query }
type Query {
    explicit(n: Int!): String
    implicit(n: Int!): String
}
"""

EXPLICIT_JS = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'Invoke', invocationType: 'RequestResponse',
           payload: { n: ctx.args.n, field: ctx.info.fieldName } };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

IMPLICIT_JS = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'Invoke', payload: { n: ctx.args.n, field: ctx.info.fieldName } };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

# Works for a while before answering, so only a caller that waits can see the answer.
FUNCTION = """import hashlib
import json
import os
import time


def handler(event, context):
    time.sleep(3)
    digest = hashlib.sha256((os.environ["SALT"] + str(event.get("n"))).encode()).hexdigest()
    return json.dumps({"event": event, "digest": digest}, sort_keys=True)
"""


def _tag_map():
    return {"sim2real": CHECK[:250]}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what, cap_s=180.0):
    """Poll ``read`` until ``done`` holds, within the check's remaining time."""
    deadline = time.monotonic() + min(cap_s, max(10.0, (ctx.time_left() or cap_s) - 30.0))
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen; last observation {last!r}")
        time.sleep(2.0)


def _role(ctx, service, statements):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-rr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK[:250]}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="invoke", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name,
                                                                PolicyName="invoke"),
                                 "NoSuchEntity"))
    return arn


def _function(ctx, role_arn, salt):
    lam = ctx.client("lambda")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", FUNCTION)
    name = ctx.unique_name("sim2real-xsvc-rr-fn-")
    logs = ctx.client("logs")
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=f"/aws/lambda/{name}"),
                             "ResourceNotFoundException"))

    def create():
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": buf.getvalue()}, Timeout=15,
                Environment={"Variables": {"SALT": salt}}, Tags=_tag_map())
        except ClientError as exc:
            # A just-created role is refused until IAM propagates it.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException":
                return None
            raise

    made = _wait_for(ctx, create, lambda r: r is not None, "the function creation", 90.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _wait_for(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
              lambda s: s == "Active", "the function reaching Active")
    return made["FunctionArn"]


def _post(url, verify, headers, body):
    """POST a GraphQL body; return (HTTP status, parsed JSON)."""
    resp = requests.post(url, json=body, headers=headers, verify=verify, timeout=40)
    return resp.status_code, (resp.json() if resp.content else {})


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Lambda resolver with invocationType RequestResponse, or with none, waits for the function
    and resolves the field to the value it returned for exactly the request payload.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-reference-lambda-js.html
    """
    appsync = ctx.client("appsync")
    salt = ctx.unique_name("s")
    fn_arn = _function(ctx, _role(ctx, "lambda.amazonaws.com", []), salt)
    ds_role = _role(ctx, "appsync.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}])

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-rr-api-"),
                                     authenticationType="API_KEY", tags=_tag_map())["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                             "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    state = _wait_for(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                      lambda r: r["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert state["status"] == "SUCCESS", f"schema creation ended {state!r}"
    appsync.create_data_source(apiId=api_id, name="fn", type="AWS_LAMBDA",
                               serviceRoleArn=ds_role,
                               lambdaConfig={"lambdaFunctionArn": fn_arn})
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="fn"),
                             "NotFoundException"))
    for field, code in (("explicit", EXPLICIT_JS), ("implicit", IMPLICIT_JS)):
        appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                                dataSourceName="fn", code=code,
                                runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
        ctx.on_cleanup(_teardown(
            lambda f=field: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName=f),
            "NotFoundException"))

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    n_explicit, n_implicit = 41, 97
    query = "query R($a: Int!, $b: Int!) { explicit(n: $a) implicit(n: $b) }"

    def ask():
        return _post(url, ctx.http_verify, {"x-api-key": key},
                     {"query": query, "variables": {"a": n_explicit, "b": n_implicit}})

    # Until the service role propagates, AppSync answers each field with a Lambda error.
    status, body = _wait_for(ctx, ask, lambda r: r[0] == 200 and not r[1].get("errors"),
                             "both Lambda fields resolving without error", 150.0)
    data = body.get("data") or {}
    for field, n in (("explicit", n_explicit), ("implicit", n_implicit)):
        raw = data.get(field)
        assert isinstance(raw, str), f"{field} did not resolve to the function's string: {body!r}"
        got = json.loads(raw)
        want = {"event": {"n": n, "field": field},
                "digest": hashlib.sha256((salt + str(n)).encode()).hexdigest()}
        assert got == want, f"{field} resolved to {got!r}, want the function's answer {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
