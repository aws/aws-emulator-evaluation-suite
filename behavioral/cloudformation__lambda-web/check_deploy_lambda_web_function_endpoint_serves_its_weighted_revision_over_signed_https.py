"""deploy-lambda-web-function-endpoint-serves-its-weighted-revision-over-signed-https."""
from __future__ import annotations

import hashlib
import io
import json
import re
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-web-function-endpoint-serves-its-weighted-revision-over-signed-https"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda-web"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged with its own name, its delete registered before the call.

    A stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


# ---- Check-specific: the prerequisites, the template, then run(). ----

_RUNTIME = "nodejs24.x"
_CODE_KEY = "app/server.zip"
_SERVER_JS = """\
const http = require('http');
const where = process.env.AWS_LAMBDA_HTTP_ENDPOINT || '';
const cut = where.lastIndexOf(':');
const host = cut > 0 ? where.slice(0, cut).replace(/^https?:\\/\\//, '') : '0.0.0.0';
const port = cut > 0 ? Number(where.slice(cut + 1)) : Number(process.env.PORT || 8080);
http.createServer((req, res) => {
  res.writeHead(200, {'Content-Type': 'text/plain'});
  res.end(process.env.REPLY_TEXT || 'no reply text configured');
}).listen(port, host);
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _package() -> bytes:
    """A deterministic .zip holding index.js, an HTTP server answering with $REPLY_TEXT."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("index.js", date_time=(2020, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        zf.writestr(info, _SERVER_JS)
    return buf.getvalue()


def _execution_role(ctx, prefix):
    """A role Lambda may assume, with no permissions; returns its ARN. Deleted last."""
    iam = ctx.client("iam")
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return role_arn


def _code_bucket(ctx, prefix, partition, function_name, grant_lambda=True):
    """A versioned bucket holding the package; with ``grant_lambda`` its policy lets Lambda read
    it for revisions of ``function_name``. Returns ``(bucket, version id)``; emptied, then
    deleted, only after every stack (registered earlier, so it runs later)."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix)
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    if grant_lambda:
        revisions = (f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:"
                     f"web-function/{function_name}/revision/*")
        s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "WebFunctionRevisionsReadPackage", "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                "Resource": f"arn:{partition}:s3:::{bucket}/*",
                "Condition": {"ArnLike": {"aws:SourceArn": revisions}},
            }],
        }))
    version = s3.put_object(Bucket=bucket, Key=_CODE_KEY, Body=_package())["VersionId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.delete_object(Bucket=bucket, Key=_CODE_KEY, VersionId=version),
        "NoSuchKey", "NoSuchVersion",
    ))
    return bucket, version

_REPLY = "endpoint routed to the stack revision"
_ENDPOINT = "front"
_ENDPOINT_DESCRIPTION = "an endpoint declared in a template"
_REVISION_ID = re.compile(r"rev-[a-z0-9]{5}")
_DOMAIN_NAME = re.compile(r"([a-z0-9-]+\.)+[a-z]+")  # the resource schema's DomainName


def _skeleton(value):
    """``value`` by form alone: digits as 9, hex letters as f, other letters as z or Z."""
    return "".join("9" if c.isdigit() else "f" if c in "abcdef" else "z" if c.islower()
                   else "Z" if c.isupper() else c for c in value)


def _template(function_name, role_arn, bucket, version, with_endpoint=True):
    """A web function, one revision of it and, with ``with_endpoint``, an IamAuth endpoint
    sending it all traffic."""
    resources = {
        "Web": {"Type": "AWS::Lambda::WebFunction", "Properties": {
            "FunctionName": function_name}},
        "Rev": {"Type": "AWS::Lambda::WebFunctionRevision", "Properties": {
            "FunctionName": {"Ref": "Web"},
            "BuildConfig": {
                "CodeConfig": {"S3Object": {"Bucket": bucket, "Key": _CODE_KEY,
                                            "VersionId": version}},
                "RuntimeConfig": {"Runtime": _RUNTIME},
            },
            "ServiceConfig": {"ExecutionRoleArn": role_arn,
                              "EnvironmentVariables": {"REPLY_TEXT": _REPLY}},
        }},
    }
    outputs = {"RevisionId": {"Value": {"Fn::GetAtt": ["Rev", "RevisionId"]}}}
    if with_endpoint:
        resources["Front"] = {"Type": "AWS::Lambda::WebFunctionEndpoint", "Properties": {
            "FunctionName": {"Ref": "Web"},
            "EndpointName": _ENDPOINT,
            "EndpointType": "HomeRegion",
            "AuthType": "IamAuth",
            "Description": _ENDPOINT_DESCRIPTION,
            "RevisionWeights": [{"RevisionId": {"Fn::GetAtt": ["Rev", "RevisionId"]},
                                 "Weight": 100}],
        }}
        outputs.update({
            "Ref": {"Value": {"Ref": "Front"}},
            "EndpointArn": {"Value": {"Fn::GetAtt": ["Front", "EndpointArn"]}},
            "DomainName": {"Value": {"Fn::GetAtt": ["Front", "DomainName"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _listed_endpoints(lw, function_name):
    """``(endpointName, endpointArn)`` of every endpoint ListWebFunctionEndpoints returns."""
    return sorted((e["endpointName"], e["endpointArn"]) for e in paginate(
        lw, "list_web_function_endpoints", "endpoints", functionName=function_name))


def _tls(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False or a trust bundle's path."""
    if verify is False:
        return ssl._create_unverified_context()  # noqa: S323 - the target asked for no verify
    if verify is True:
        return ssl.create_default_context()
    return ssl.create_default_context(cafile=verify)


def _get(ctx, url, headers):
    """``(status, body text)`` of one HTTPS GET; an HTTP error status is returned, not raised."""
    req = urllib.request.Request(url, method="GET", headers=headers)
    tls = _tls(ctx.http_verify)
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _signed_headers(ctx, url):
    """SigV4 headers for a GET of ``url`` as service ``lambda``, with the payload-hash header."""
    env = ctx.subprocess_env()
    creds = Credentials(env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY"),
                        env.get("AWS_SESSION_TOKEN"))
    assert creds.access_key and creds.secret_key, "ctx.subprocess_env() carries no credentials"
    req = AWSRequest(method="GET", url=url,
                     headers={"X-Amz-Content-SHA256": hashlib.sha256(b"").hexdigest()})
    SigV4Auth(creds, "lambda", ctx.region).add_auth(req)
    return dict(req.headers.items())


def _served(ctx, url, timeout_s=240.0):
    """Signed GETs, re-signed each time, until one is answered 200 or the deadline passes."""
    deadline = time.monotonic() + timeout_s
    while True:
        status, body = _get(ctx, url, _signed_headers(ctx, url))
        if status == 200 or time.monotonic() > deadline:
            return status, body
        time.sleep(2)


def _refusal(call):
    """``(code, message)`` of the ClientError ``call()`` raises; a success fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


_ROLE_NOT_YET = "cannot be assumed by lambda.amazonaws.com"


def _role_not_yet_assumable(cf, stack_id):
    """Whether a resource failed only because IAM had not yet propagated the new execution role."""
    return any(e["ResourceStatus"] == "CREATE_FAILED"
               and _ROLE_NOT_YET in (e.get("ResourceStatusReason") or "")
               for e in stack_events(cf, stack_id))


def _deploy(ctx, cf, prefix, template, timeout_s, what="stack", attempts=4):
    """A new stack's StackId once CREATE_COMPLETE; one rolled back on a role IAM has not yet
    propagated is deleted and redeployed afresh, at most ``attempts`` times."""
    for n in range(attempts):
        stack_id = create_stack(ctx, cf, ctx.unique_name(prefix), template)
        status = wait_stack(cf, stack_id, timeout_s=timeout_s)
        if status == "CREATE_COMPLETE":
            return stack_id
        if n + 1 == attempts or not _role_not_yet_assumable(cf, stack_id):
            raise AssertionError(
                f"{what} ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
        delete_stack(cf, stack_id)
        time.sleep(5 * 2 ** n)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation",
      "concern:data-plane", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A CloudFormation AWS::Lambda::WebFunctionEndpoint is the endpoint Lambda lists and serves:
    a signed GET gets the reply its weighted revision configures, an unsigned one is refused,
    and dropping it from the template leaves GetWebFunctionEndpoint reporting it absent."""
    cf = ctx.client("cloudformation")
    lw = ctx.client("lambda-web")
    function_name = ctx.unique_name("sim2real-cfnlw-ep-w-")
    role_arn = _execution_role(ctx, "sim2real-cfnlw-ep-role-")
    partition = role_arn.split(":")[1]
    bucket, version = _code_bucket(ctx, "sim2real-cfnlw-ep-", partition, function_name)

    stack_id = _deploy(ctx, cf, "sim2real-cfnlw-ep-",
                       _template(function_name, role_arn, bucket, version), 900.0)
    out = stack_outputs(cf, stack_id)
    assert _REVISION_ID.fullmatch(out["RevisionId"]), (
        f"GetAtt RevisionId has the form {_skeleton(out['RevisionId'])!r}, "
        f"not {_REVISION_ID.pattern!r}"
    )
    assert _DOMAIN_NAME.fullmatch(out["DomainName"]) and len(out["DomainName"]) <= 253, (
        f"GetAtt DomainName has the form {_skeleton(out['DomainName'])!r}, not a DNS name"
    )
    function_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:web-function/{function_name}"
    endpoint_arn = f"{function_arn}/endpoint/{_ENDPOINT}"

    listed = until(lambda: _listed_endpoints(lw, function_name), bool)
    assert listed == [(_ENDPOINT, endpoint_arn)], (
        f"ListWebFunctionEndpoints lists {listed!r}, expected only {_ENDPOINT!r}"
    )
    assert (out["Ref"], out["EndpointArn"]) == (endpoint_arn, endpoint_arn), (
        f"Ref {out['Ref']!r} and GetAtt EndpointArn {out['EndpointArn']!r}, want {endpoint_arn!r}"
    )
    got = lw.get_web_function_endpoint(functionName=function_name, endpointName=_ENDPOINT)
    seen = {k: got.get(k) for k in ("endpointArn", "functionArn", "endpointType", "authType",
                                    "description", "revisionWeights", "domainName", "state")}
    want = {"endpointArn": endpoint_arn, "functionArn": function_arn, "endpointType": "HomeRegion",
            "authType": "IamAuth", "description": _ENDPOINT_DESCRIPTION,
            "revisionWeights": [{"revisionId": out["RevisionId"], "weight": 100}],
            "domainName": out["DomainName"], "state": "Active"}
    assert seen == want, f"GetWebFunctionEndpoint reads {seen!r}, expected {want!r}"

    # The endpoint's use: IamAuth serves a signed request from the weighted revision, whose
    # environment alone carries the reply, and refuses the same request unsigned.
    url = ctx.endpoint_url(out["DomainName"])
    status, body = _served(ctx, url)
    assert (status, body) == (200, _REPLY), (
        f"signed GET answered {status} {body!r}, expected 200 {_REPLY!r}"
    )
    status, body = _get(ctx, url, {})
    assert status == 403, f"unsigned GET to an IamAuth endpoint answered {status} {body!r}"

    # Child first: an update dropping only the endpoint deletes it while the function answers.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(function_name, role_arn, bucket, version, False))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", (
        f"endpoint-dropping update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    parent = lw.get_web_function(functionName=function_name)
    assert parent["functionArn"] == function_arn, f"the web function reads {parent!r}"
    until_raises(lambda: lw.get_web_function_endpoint(
        functionName=function_name, endpointName=_ENDPOINT))
    got = _refusal(lambda: lw.get_web_function_endpoint(
        functionName=function_name, endpointName=_ENDPOINT))
    assert got == ("ResourceNotFoundException", f"The endpoint {_ENDPOINT} does not exist."), (
        f"the deleted resource reads {got!r}"
    )
    left = until(lambda: _listed_endpoints(lw, function_name), lambda rows: rows == [])
    assert left == [], f"after dropping the endpoint the function lists {left!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: lw.get_web_function(functionName=function_name))
    got = _refusal(lambda: lw.get_web_function(functionName=function_name))
    assert got == ("ResourceNotFoundException", f"The function {function_arn} does not exist."), (
        f"the deleted resource reads {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
