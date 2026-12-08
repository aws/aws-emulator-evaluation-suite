"""deploy-lambda-web-function-revision-reads-back-its-build-and-service-config-then-child-delete."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-web-function-revision-reads-back-its-build-and-service-config-then-child-delete"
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

_REPLY = "revision configured by a stack"
_DESCRIPTION = "a revision declared in a template"
_REVISION_ID = re.compile(r"rev-[a-z0-9]{5}")


def _skeleton(value):
    """``value`` by form alone: digits as 9, hex letters as f, other letters as z or Z."""
    return "".join("9" if c.isdigit() else "f" if c in "abcdef" else "z" if c.islower()
                   else "Z" if c.isupper() else c for c in value)


def _template(function_name, role_arn, bucket, version, with_revision=True):
    """A web function and, with ``with_revision``, one revision of it built from the package."""
    resources = {"Web": {"Type": "AWS::Lambda::WebFunction", "Properties": {
        "FunctionName": function_name}}}
    outputs = {"FunctionRef": {"Value": {"Ref": "Web"}}}
    if with_revision:
        resources["Rev"] = {"Type": "AWS::Lambda::WebFunctionRevision", "Properties": {
            "FunctionName": {"Ref": "Web"},
            "Description": _DESCRIPTION,
            "BuildConfig": {
                "CodeConfig": {"S3Object": {"Bucket": bucket, "Key": _CODE_KEY,
                                            "VersionId": version}},
                "RuntimeConfig": {"Runtime": _RUNTIME},
            },
            "ServiceConfig": {
                "ExecutionRoleArn": role_arn,
                "TimeoutSeconds": 20,
                "MaxConcurrencyPerEnvironment": 4,
                "EnvironmentVariables": {"REPLY_TEXT": _REPLY},
            },
        }}
        outputs.update({
            "Ref": {"Value": {"Ref": "Rev"}},
            "RevisionId": {"Value": {"Fn::GetAtt": ["Rev", "RevisionId"]}},
            "RevisionArn": {"Value": {"Fn::GetAtt": ["Rev", "RevisionArn"]}},
            "FunctionArn": {"Value": {"Fn::GetAtt": ["Rev", "FunctionArn"]}},
            "State": {"Value": {"Fn::GetAtt": ["Rev", "State"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _listed_revisions(lw, function_name):
    """``(revisionId, revisionArn)`` of every revision ListWebFunctionRevisions returns."""
    return sorted((r["revisionId"], r["revisionArn"]) for r in paginate(
        lw, "list_web_function_revisions", "revisions", functionName=function_name))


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


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation AWS::Lambda::WebFunctionRevision is the revision Lambda lists and reads.

    Its Ref and GetAtts equal Lambda's, its build and service config read back as templated, and
    an update dropping it deletes that revision while the web function still answers.
    """
    cf = ctx.client("cloudformation")
    lw = ctx.client("lambda-web")
    function_name = ctx.unique_name("sim2real-cfnlw-rev-w-")
    role_arn = _execution_role(ctx, "sim2real-cfnlw-rev-role-")
    partition = role_arn.split(":")[1]
    bucket, version = _code_bucket(ctx, "sim2real-cfnlw-rev-", partition, function_name)

    stack_id = _deploy(ctx, cf, "sim2real-cfnlw-rev-",
                       _template(function_name, role_arn, bucket, version), 600.0)
    out = stack_outputs(cf, stack_id)
    function_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:web-function/{function_name}"
    revision_id = out["RevisionId"]
    assert _REVISION_ID.fullmatch(revision_id), (
        f"GetAtt RevisionId has the form {_skeleton(revision_id)!r}, not {_REVISION_ID.pattern!r}"
    )
    revision_arn = f"{function_arn}/revision/{revision_id}"

    listed = until(lambda: _listed_revisions(lw, function_name),
                   lambda rows: revision_id in [r[0] for r in rows])
    assert listed == [(revision_id, revision_arn)], (
        f"ListWebFunctionRevisions lists {listed!r}, expected only the templated revision"
    )
    assert (out["Ref"], out["RevisionArn"], out["FunctionArn"]) == (
        revision_arn, revision_arn, function_arn), f"Ref and GetAtts read {out!r}"

    got = lw.get_web_function_revision(functionName=function_name, revisionId=revision_id)
    seen = (got["revisionArn"], got["functionArn"], got.get("description"), got["state"])
    assert seen == (revision_arn, function_arn, _DESCRIPTION, "Active"), (
        f"GetWebFunctionRevision reads {seen!r}"
    )
    assert out["State"] == got["state"], f"GetAtt State {out['State']!r} != {got['state']!r}"
    build = got["buildConfig"]
    want_build = {
        "codeConfig": {"s3Object": {"bucket": bucket, "key": _CODE_KEY, "versionId": version}},
        "runtimeConfig": {"runtime": _RUNTIME},
    }
    assert build == want_build, f"buildConfig reads {build!r}, expected {want_build!r}"
    service = {k: got["serviceConfig"].get(k) for k in (
        "executionRoleArn", "timeoutSeconds", "maxConcurrencyPerEnvironment",
        "environmentVariables")}
    want_service = {"executionRoleArn": role_arn, "timeoutSeconds": 20,
                    "maxConcurrencyPerEnvironment": 4,
                    "environmentVariables": {"REPLY_TEXT": _REPLY}}
    assert service == want_service, f"serviceConfig reads {service!r}, expected {want_service!r}"

    # Child first: dropping the revision from the template deletes it, the function still answers.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(function_name, role_arn, bucket, version, False))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"revision-dropping update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    parent = lw.get_web_function(functionName=function_name)
    assert parent["functionArn"] == function_arn, f"the web function reads {parent!r}"
    until_raises(lambda: lw.get_web_function_revision(
        functionName=function_name, revisionId=revision_id))
    got = _refusal(lambda: lw.get_web_function_revision(
        functionName=function_name, revisionId=revision_id))
    assert got == ("ResourceNotFoundException", f"The revision {revision_id} does not exist."), (
        f"the deleted resource reads {got!r}"
    )
    left = until(lambda: _listed_revisions(lw, function_name),
                 lambda rows: revision_id not in [r[0] for r in rows])
    assert left == [], f"after dropping the revision the function lists {left!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: lw.get_web_function(functionName=function_name))
    got = _refusal(lambda: lw.get_web_function(functionName=function_name))
    assert got == ("ResourceNotFoundException", f"The function {function_arn} does not exist."), (
        f"the deleted resource reads {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
