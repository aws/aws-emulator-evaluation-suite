"""vtl-lambda-request-unsupported-invocation-type-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-lambda-request-unsupported-invocation-type-rejected"
GROUP = "lambda-resolver"
SERVICES = ["appsync", "lambda"]

SDL = """schema { query: Query }
type Query {
  waited(token: String!): String
  dryrun(token: String!): String
}
"""

# The function records every invocation it serves as a tag on itself, so whether AppSync called it
# is read back through the Lambda API rather than through the GraphQL answer.
HANDLER = '''import boto3

_lambda = boto3.client("lambda")


def handler(event, context):
    _lambda.tag_resource(
        Resource=context.invoked_function_arn,
        Tags={"seen-" + event["field"]: event["token"]},
    )
    return "served-" + event["token"]
'''

RESPONSE_VTL = "$util.toJson($ctx.result)"


def _request_vtl(field, invocation_type):
    return (
        '{"version": "2018-05-29", "operation": "Invoke", '
        '"invocationType": "' + invocation_type + '", '
        '"payload": {"field": "' + field + '", "token": $util.toJson($ctx.args.token)}}'
    )


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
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
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _window(ctx, cap_s):
    """A wait of at most cap_s that always leaves the runner time for teardown."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(10.0, min(cap_s, left - 60.0))


def _poll(ctx, read, done, what, cap_s=180.0):
    end = time.monotonic() + _window(ctx, cap_s)
    pause = 1.0
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen; last observation {got!r}")
        time.sleep(pause)
        pause = min(2.0, pause * 1.5)


def _with_new_role(ctx, call, retry_code):
    """Retry a call a brand-new IAM role is not yet usable for; IAM reports no readiness."""
    end = time.monotonic() + _window(ctx, 120.0)
    pause = 2.0
    for _ in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or time.monotonic() > end:
                raise
        time.sleep(pause)
        pause = min(16.0, pause * 2)
    return call()


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _role(ctx, iam, principal, statements):
    name = ctx.unique_name("sim2real-xsvc-ait-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="grant",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"))
    return arn


def _seen(lam, fn_arn):
    return {k: v for k, v in lam.list_tags(Resource=fn_arn)["Tags"].items()
            if k.startswith("seen-")}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Lambda request template naming invocationType 'DryRun', a Lambda invocation type
    AppSync does not offer, is refused at query time and the function is never called.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    svc = ctx.client("appsync")

    fn_name = ctx.unique_name("sim2real-xsvc-ait-fn-")
    own_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    exec_role = _role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:TagResource", "Resource": own_arn},
    ])
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _with_new_role(ctx, lambda: lam.create_function(
        FunctionName=fn_name, Runtime="python3.13", Role=exec_role, Handler="index.handler",
        Code={"ZipFile": _zip(HANDLER)}, Timeout=20, Tags={"sim2real": CHECK},
    ), "InvalidParameterValueException")["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ds_role = _role(ctx, iam, "appsync.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
    ])

    api = svc.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-ait-api-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: svc.delete_graphql_api(apiId=api_id), "NotFoundException"))
    svc.start_schema_creation(apiId=api_id, definition=SDL.encode())
    schema = _poll(ctx, lambda: svc.get_schema_creation_status(apiId=api_id)["status"],
                   lambda s: s in ("SUCCESS", "FAILED"), "schema creation", 120.0)
    assert schema == "SUCCESS", f"schema creation ended {schema!r}, expected 'SUCCESS'"
    key = svc.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: svc.delete_api_key(apiId=api_id, id=key),
                             "NotFoundException"))

    svc.create_data_source(apiId=api_id, name="fn", type="AWS_LAMBDA", serviceRoleArn=ds_role,
                           lambdaConfig={"lambdaFunctionArn": fn_arn})
    ctx.on_cleanup(_teardown(lambda: svc.delete_data_source(apiId=api_id, name="fn"),
                             "NotFoundException"))
    for field, invocation_type in (("waited", "RequestResponse"), ("dryrun", "DryRun")):
        svc.create_resolver(apiId=api_id, typeName="Query", fieldName=field, dataSourceName="fn",
                            requestMappingTemplate=_request_vtl(field, invocation_type),
                            responseMappingTemplate=RESPONSE_VTL)
        ctx.on_cleanup(_teardown(
            lambda f=field: svc.delete_resolver(apiId=api_id, typeName="Query", fieldName=f),
            "NotFoundException"))

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    def ask(field, token):
        resp = requests.post(url, json={"query": f'{{ {field}(token: "{token}") }}'},
                             headers={"x-api-key": key}, timeout=40, verify=ctx.http_verify)
        assert resp.status_code == 200, (
            f"{field} answered HTTP {resp.status_code}: {resp.text[:300]!r}")
        return resp.json()

    # Positive control first; the service role's invoke grant needs a moment to take effect.
    first = uuid.uuid4().hex[:12]
    control = _poll(ctx, lambda: ask("waited", first),
                    lambda b: (b.get("data") or {}).get("waited") is not None,
                    "the 'RequestResponse' resolver answering", 240.0)
    assert control == {"data": {"waited": f"served-{first}"}}, (
        f"the 'RequestResponse' resolver must return the function's result, got {control!r}")

    refused_token = uuid.uuid4().hex[:12]
    refused = ask("dryrun", refused_token)
    assert refused.get("data") == {"dryrun": None}, (
        f"the refused field must resolve to null, got data {refused.get('data')!r}")
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    assert got == ("MappingTemplate", "Unsupported invocation type 'DryRun'.", ["dryrun"]), (
        f"expected ('MappingTemplate', \"Unsupported invocation type 'DryRun'.\", ['dryrun']), "
        f"got {got!r}")

    # A later synchronous call through the same data source is the barrier: once its tag is
    # visible, a call made by the refused request would have been recorded too.
    second = uuid.uuid4().hex[:12]
    assert ask("waited", second) == {"data": {"waited": f"served-{second}"}}, (
        "the 'RequestResponse' resolver stopped answering after the refusal")
    seen = _poll(ctx, lambda: _seen(lam, fn_arn), lambda t: t.get("seen-waited") == second,
                 "the control invocation's tag", 60.0)
    assert "seen-dryrun" not in seen, (
        f"the function ran for the refused request: its tags are {seen!r}")

    # Restore the one broken thing and the identical query now reaches the function.
    svc.update_resolver(apiId=api_id, typeName="Query", fieldName="dryrun", dataSourceName="fn",
                        requestMappingTemplate=_request_vtl("dryrun", "RequestResponse"),
                        responseMappingTemplate=RESPONSE_VTL)
    fixed_token = uuid.uuid4().hex[:12]
    fixed = _poll(ctx, lambda: ask("dryrun", fixed_token),
                  lambda b: (b.get("data") or {}).get("dryrun") is not None,
                  "the corrected resolver answering", 120.0)
    assert fixed == {"data": {"dryrun": f"served-{fixed_token}"}}, (
        f"with invocationType 'RequestResponse' the same field must return the function's "
        f"result, got {fixed!r}")
    after = _poll(ctx, lambda: _seen(lam, fn_arn),
                  lambda t: t.get("seen-dryrun") == fixed_token,
                  "the corrected resolver's invocation tag", 60.0)
    assert after.get("seen-dryrun") == fixed_token, f"tags after the fix: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
