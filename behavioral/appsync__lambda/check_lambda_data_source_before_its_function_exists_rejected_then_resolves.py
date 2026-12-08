"""lambda-data-source-before-its-function-exists-rejected-then-resolves."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-data-source-before-its-function-exists-rejected-then-resolves"
GROUP = "lambda-data-source"
SERVICES = ["appsync", "lambda"]

_SCHEMA = "type Query { shout(word: String!): String }\nschema { query: Query }\n"
_HANDLER = '''
def handler(event, context):
    return event["arguments"]["word"].upper() + "!"
'''
_ROLE_BUDGET_S = 90.0
_SCHEMA_BUDGET_S = 120.0


def _teardown(undo, *gone_codes):
    """Run ``undo``; return quietly only when AWS says the resource is already gone."""

    def _undo():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return _undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=150.0):
    """Delete ``name`` until ``reads`` reads in a row find it absent; raise past ``budget_s``."""
    stop = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as err:
                if err.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _tls_context(ctx):
    """An SSL context honouring ``ctx.http_verify`` (True, False or a CA bundle path)."""
    setting = ctx.http_verify
    if isinstance(setting, str):
        return ssl.create_default_context(cafile=setting)
    tls = ssl.create_default_context()
    if setting is False:
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
    return tls


def _graphql(ctx, url, key, word):
    payload = json.dumps({"query": "query($w: String!) { shout(word: $w) }",
                          "variables": {"w": word}}).encode()
    req = urllib.request.Request(ctx.endpoint_url(url), data=payload, method="POST",
                                 headers={"Content-Type": "application/json", "x-api-key": key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls_context(ctx)) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


_MISSING_TAIL = " (SDK Attempt Count: 1)"


def _assert_not_found(err, fn_arn):
    """``err`` is Lambda's not-found answer wrapped around the request id the call makes up."""
    kind, reason = err.get("errorType"), err.get("message") or ""
    assert kind == "Lambda:IllegalArgument", f"errorType {kind!r}, message {reason!r}"
    head = ("software.amazon.awssdk.services.lambda.model.ResourceNotFoundException: "
            f"Function not found: {fn_arn}:$LATEST (Service: Lambda, Status Code: 404, Request ID: ")
    assert reason.startswith(head) and reason.endswith(_MISSING_TAIL), f"message {reason!r}"


def _zip():
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as bundle:
        bundle.writestr("shout.py", _HANDLER)
    return raw.getvalue()


def _role(ctx, iam, service, policy=None):
    name = ctx.unique_name("sim2real-xsvc-dsearly-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy:
        iam.put_role_policy(RoleName=name, PolicyName="invoke-one-function",
                            PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke-one-function"),
            "NoSuchEntity"))
    return arn


def _api(ctx, sync):
    api = sync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-dsearly-"),
                                  authenticationType="API_KEY",
                                  tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: sync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = sync.create_api_key(apiId=api_id)["apiKey"]["id"]
    sync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    stop = time.monotonic() + _SCHEMA_BUDGET_S
    while True:
        state = sync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "FAILED"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"schema creation still {state['status']!r} after the budget")
        time.sleep(2)
    assert state["status"] == "SUCCESS", f"schema creation ended {state!r}"
    return api_id, api["uris"]["GRAPHQL"], key


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """AppSync accepts a Lambda data source whose lambdaFunctionArn names no function yet; a query
    through it answers a Lambda not-found error, and once the function exists the same query
    resolves to what the function returns.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-reference-lambda-js.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    sync = ctx.client("appsync")
    fn = ctx.unique_name("sim2real-xsvc-dsearly-fn-")[:64]
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    ds_role = _role(ctx, iam, "appsync.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}]})
    api_id, url, key = _api(ctx, sync)

    made = sync.create_data_source(apiId=api_id, name="shouter", type="AWS_LAMBDA",
                                   serviceRoleArn=ds_role,
                                   lambdaConfig={"lambdaFunctionArn": fn_arn})["dataSource"]
    assert made["lambdaConfig"] == {"lambdaFunctionArn": fn_arn}, (
        f"data source lambdaConfig: {made.get('lambdaConfig')!r}")
    sync.create_resolver(apiId=api_id, typeName="Query", fieldName="shout",
                         dataSourceName="shouter")

    # The data source's role is new; poll past IAM's propagation to the function lookup itself.
    early = None
    for attempt in range(10):
        early = _graphql(ctx, url, key, "hello")
        errs = early[1].get("errors") or [{}]
        if errs[0].get("errorType") != "Unauthorized":
            break
        time.sleep(min(2 ** attempt, 10))
    status, body = early
    errs = body.get("errors") or []
    assert status == 200 and body.get("data") == {"shout": None}, (
        f"query before the function existed: HTTP {status}, data {body.get('data')!r}")
    assert [(e.get("errorType"), e.get("path")) for e in errs] == [
        ("Lambda:IllegalArgument", ["shout"])], f"errors before the function existed: {errs!r}"
    _assert_not_found(errs[0], fn_arn)
    stored = sync.get_data_source(apiId=api_id, name="shouter")["dataSource"]
    assert stored["lambdaConfig"] == {"lambdaFunctionArn": fn_arn}, (
        f"stored data source after the failed query: {stored.get('lambdaConfig')!r}")

    exec_role = _role(ctx, iam, "lambda.amazonaws.com")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    stop = time.monotonic() + _ROLE_BUDGET_S
    pause = 1.0
    while True:
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Role=exec_role,
                                Handler="shout.handler", Code={"ZipFile": _zip()},
                                Tags={"sim2real": CHECK})
            break
        except ClientError as err:
            # Lambda refuses a role IAM created moments ago until it becomes assumable.
            if err.response["Error"]["Code"] != "InvalidParameterValueException" or time.monotonic() > stop:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 45})

    late = None
    for attempt in range(8):
        late = _graphql(ctx, url, key, "hello")
        if late[1].get("data") == {"shout": "HELLO!"}:
            break
        time.sleep(min(2 ** attempt, 8))
    assert late == (200, {"data": {"shout": "HELLO!"}}), (
        f"the same query once the function existed answered {late!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
