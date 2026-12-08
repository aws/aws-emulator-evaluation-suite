"""deploy-lambda-web-function-revision-from-a-bucket-lambda-cannot-read-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-web-function-revision-from-a-bucket-lambda-cannot-read-rejected"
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
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice."""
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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` with its per-call and per-run values masked, so a reason compares exactly."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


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
    """A versioned bucket holding the package, readable by revisions of ``function_name`` when
    ``grant_lambda``; returns ``(bucket, version id)``."""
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

_REJECTED = (
    "Lambda service principal lambda.amazonaws.com does not have s3:GetObject and "
    f"s3:GetObjectVersion permission on s3://<name>/{_CODE_KEY}. Update the bucket policy to "
    "grant the Lambda service principal access and retry. (Service: Lambda Web; Operation: "
    "CreateWebFunctionRevision; Status Code: 400; Error Code: ValidationException; "
    "Request ID: <id>)",
    "InvalidRequest",
)


def _template(function_name, role_arn, bucket=None, version=None):
    """A web function and, when a bucket is given, one revision built from its package."""
    resources = {"Web": {"Type": "AWS::Lambda::WebFunction", "Properties": {
        "FunctionName": function_name}}}
    if bucket is not None:
        resources["Rev"] = {"Type": "AWS::Lambda::WebFunctionRevision", "Properties": {
            "FunctionName": {"Ref": "Web"},
            "BuildConfig": {
                "CodeConfig": {"S3Object": {"Bucket": bucket, "Key": _CODE_KEY,
                                            "VersionId": version}},
                "RuntimeConfig": {"Runtime": _RUNTIME},
            },
            "ServiceConfig": {"ExecutionRoleArn": role_arn},
        }}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _revision_states(lw, function_name):
    """The state of every revision ListWebFunctionRevisions returns for the function."""
    return sorted(r["state"] for r in paginate(
        lw, "list_web_function_revisions", "revisions", functionName=function_name))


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


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack update adding a web function revision whose package bucket grants Lambda no read
    rolls back with Lambda's refusal and leaves the function no revision, while the same
    revision from a bucket granting lambda.amazonaws.com read deploys Active."""
    cf = ctx.client("cloudformation")
    lw = ctx.client("lambda-web")
    good_fn = ctx.unique_name("sim2real-cfnlw-acl-ok-")
    bad_fn = ctx.unique_name("sim2real-cfnlw-acl-no-")
    role_arn = _execution_role(ctx, "sim2real-cfnlw-acl-role-")
    partition = role_arn.split(":")[1]
    good_bucket, good_version = _code_bucket(ctx, "sim2real-cfnlw-acl-ok-", partition, good_fn)
    bad_bucket, bad_version = _code_bucket(ctx, "sim2real-cfnlw-acl-no-", partition, bad_fn,
                                           grant_lambda=False)

    # Positive control: the bucket's policy is the only difference.
    _deploy(ctx, cf, "sim2real-cfnlw-acl-okstack-",
            _template(good_fn, role_arn, good_bucket, good_version), 600.0, "control stack")
    states = until(lambda: _revision_states(lw, good_fn), bool)
    assert states == ["Active"], f"the control function's revisions are {states!r}"

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnlw-acl-nostack-"),
                          _template(bad_fn, role_arn))
    status = wait_stack(cf, bad_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", f"function-only stack ended {status!r}"
    cf.update_stack(StackName=bad_id,
                    TemplateBody=_template(bad_fn, role_arn, bad_bucket, bad_version))
    status = wait_stack(cf, bad_id, timeout_s=600.0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"the update adding an unreadable revision ended {status!r}"
    )
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by Lambda: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Rev")
    got = handler_reason(reason, ctx.account, bad_bucket, bad_fn)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # Lambda refused the revision, so the function that survives the rollback has none.
    function = lw.get_web_function(functionName=bad_fn)
    assert function["state"] == "Active", f"the surviving function reads {function!r}"
    states = _revision_states(lw, bad_fn)
    assert states == [], f"the refused revision is listed: {states!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
