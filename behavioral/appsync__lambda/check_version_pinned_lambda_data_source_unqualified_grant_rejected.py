"""version-pinned-lambda-data-source-unqualified-grant-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "version-pinned-lambda-data-source-unqualified-grant-rejected"
GROUP = "lambda-data-source"
SERVICES = ["appsync", "lambda"]

_HANDLER = """
import os

def handler(event, context):
    return {"marker": os.environ["MARK"], "version": context.function_version}
"""

_SDL = """
type Reply { marker: String version: String }
type Query { pinned: Reply latest: Reply }
schema { query: Query }
"""

_CODE = """
export function request(ctx) { return { operation: 'Invoke', payload: { field: ctx.info.fieldName } }; }
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

_QUERY = "query { pinned { marker version } latest { marker version } }"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, budget_s=120.0):
    """Delete ``name`` until three consecutive reads find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} still present after {budget_s}s")
            time.sleep(2)


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _until(probe, what, budget_s=120.0):
    """Call ``probe`` until it returns something truthy; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if last:
            return last
        time.sleep(2)
    raise AssertionError(f"{what} not reached in {budget_s}s; last value {last!r}")


def _role(ctx, iam, principal, label):
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name, arn


def _grant_invoke(ctx, iam, role, resources):
    doc = {"Version": "2012-10-17",
           "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                          "Resource": resources}]}
    iam.put_role_policy(RoleName=role, PolicyName="invoke", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="invoke"),
                             "NoSuchEntity"))


def _graphql(ctx, uri, key):
    url, extra = ctx.endpoint_route(uri)
    resp = requests.post(url, json={"query": _QUERY}, timeout=40, verify=ctx.http_verify,
                         headers={"x-api-key": key, **extra})
    assert resp.status_code == 200, f"GraphQL POST answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Lambda data source pinned to a version ARN is refused when the service role may invoke
    only the unqualified function, while the unqualified data source on the same role still works;
    granting the version ARN makes the pinned field return the published version's output.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    svc = ctx.client("appsync")
    logs = ctx.client("logs")

    exec_role, exec_arn = _role(ctx, iam, "lambda.amazonaws.com", "fn")
    ds_role, ds_arn = _role(ctx, iam, "appsync.amazonaws.com", "ds")

    fn = ctx.unique_name("sim2real-xsvc-pin-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    created = None
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="index.handler", Role=exec_arn,
                Code={"ZipFile": _zip(_HANDLER)}, Environment={"Variables": {"MARK": "first"}},
                Timeout=10, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # the new execution role is not assumable yet
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    fn_arn = created["FunctionArn"]
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    version = lam.publish_version(FunctionName=fn)["Version"]
    version_arn = f"{fn_arn}:{version}"
    lam.update_function_configuration(FunctionName=fn,
                                      Environment={"Variables": {"MARK": "second"}})
    lam.get_waiter("function_updated_v2").wait(FunctionName=fn,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    _grant_invoke(ctx, iam, ds_role, [fn_arn])

    api = svc.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-pin-"),
                                 authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: svc.delete_graphql_api(apiId=api_id), "NotFoundException"))
    svc.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _until(lambda: svc.get_schema_creation_status(apiId=api_id)["status"] == "SUCCESS",
           "schema creation SUCCESS")
    key = svc.create_api_key(apiId=api_id)["apiKey"]["id"]

    for field, target in (("pinned", version_arn), ("latest", fn_arn)):
        ds_name = f"{field}_source"
        svc.create_data_source(apiId=api_id, name=ds_name, type="AWS_LAMBDA",
                               serviceRoleArn=ds_arn, lambdaConfig={"lambdaFunctionArn": target})
        svc.create_resolver(apiId=api_id, typeName="Query", fieldName=field, dataSourceName=ds_name,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_CODE)

    stored = svc.get_data_source(apiId=api_id, name="pinned_source")["dataSource"]
    assert stored["lambdaConfig"]["lambdaFunctionArn"] == version_arn, (
        f"the pinned data source stored {stored['lambdaConfig']!r}, not the version ARN"
    )

    uri = api["uris"]["GRAPHQL"]

    def latest_answers():
        out = _graphql(ctx, uri, key)
        return out if (out.get("data") or {}).get("latest") else None

    denied = _until(latest_answers, "the unqualified field answering through the service role")
    assert denied["data"]["latest"] == {"marker": "second", "version": "$LATEST"}, (
        f"the unqualified data source returned {denied['data']['latest']!r}"
    )
    assert denied["data"]["pinned"] is None, (
        f"the pinned field resolved without a grant on the version: {denied['data']['pinned']!r}"
    )
    assert [e.get("path") for e in denied["errors"]] == [["pinned"]], (
        f"expected exactly one error, on the pinned field: {denied['errors']!r}"
    )
    refusal = denied["errors"][0]
    # The message ends with the Lambda request id, which only the response can carry.
    head, sep, tail = refusal["message"].partition(" (Service: Lambda, Status Code: 403, Request ID: ")
    assert (refusal.get("errorType"), head) == (
        "Lambda:IllegalArgument",
        f"software.amazon.awssdk.services.lambda.model.LambdaException: User: "
        f"arn:aws:sts::{ctx.account}:assumed-role/{ds_role}/APPSYNC_ASSUME_ROLE is not "
        f"authorized to perform: lambda:InvokeFunction on resource: {version_arn} because no "
        f"identity-based policy allows the lambda:InvokeFunction action",
    ), f"the refused pinned field reported {refusal!r}"
    assert sep and re.fullmatch(r"[0-9a-f-]{36}\) \(SDK Attempt Count: \d+\)", tail), (
        f"the refusal message did not end with the Lambda status and request id: {refusal!r}"
    )

    _grant_invoke(ctx, iam, ds_role, [fn_arn, version_arn])

    def pinned_answers():
        out = _graphql(ctx, uri, key)
        return out if (out.get("data") or {}).get("pinned") else None

    granted = _until(pinned_answers, "the pinned field answering once its version is granted")
    assert granted["data"]["pinned"] == {"marker": "first", "version": version}, (
        f"the version-pinned data source returned {granted['data']['pinned']!r}, "
        f"not version {version!r}'s configuration"
    )
    assert "errors" not in granted, f"the granted query still reported errors {granted['errors']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
