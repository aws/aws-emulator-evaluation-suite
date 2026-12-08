"""deploy-hook-default-version-naming-an-unregistered-version-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-hook-default-version-naming-an-unregistered-version-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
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
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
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


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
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


# ---- Check-specific: the private hook it registers, the template, then run(). ----


def _hook_package(type_name: str) -> bytes:
    """A hook project zip (schema, project config, handler bundle); the handler is never invoked."""
    schema = {
        "typeName": type_name,
        "description": "Hook whose default version a stack chooses.",
        "documentationUrl": "https://example.com/hook-docs",
        "typeConfiguration": {
            "properties": {"Mode": {"description": "Unused setting.", "type": "string"}},
            "additionalProperties": False,
        },
        "handlers": {"preCreate": {"targetNames": ["AWS::SQS::Queue"], "permissions": []}},
        "additionalProperties": False,
    }
    bundle = io.BytesIO()
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.writestr("hookstub.py", "def hook(event, context):\n"
                                   "    return {'hookStatus': 'SUCCESS', 'message': 'ok'}\n")
    config = {
        "artifact_type": "HOOK", "typeName": type_name, "language": "python311",
        "runtime": "python3.11", "entrypoint": "hookstub.hook", "testEntrypoint": "hookstub.hook",
        "settings": {"protocolVersion": "2.0.0"},
    }
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        zf.writestr("schema.json", json.dumps(schema))
        zf.writestr(".rpdk-config", json.dumps(config))
        zf.writestr("ResourceProvider.zip", bundle.getvalue())
    return out.getvalue()


def _package_bucket(ctx, s3) -> str:
    """A bucket of the check's own that the registry service principal may read packages from."""
    bucket = ctx.unique_name("sim2real-hdv-pkg-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    cfg = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **cfg)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    reader = {"Service": "resources.cloudformation.amazonaws.com"}
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": reader, "Action": "s3:GetObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/*",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
            {"Effect": "Allow", "Principal": reader, "Action": "s3:GetBucketLocation",
             "Resource": f"arn:{partition}:s3:::{bucket}",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
        ],
    }))
    return bucket


def _drop_bucket(s3, bucket: str) -> None:
    try:
        keys = [{"Key": o["Key"]} for o in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket)]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise AssertionError(f"objects left in the package bucket: {errors[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _register(cf, s3, bucket: str, type_name: str, key: str) -> str:
    """Register one hook version from the bucket and return its TypeVersionArn once COMPLETE."""
    s3.put_object(Bucket=bucket, Key=key, Body=_hook_package(type_name))
    token = cf.register_type(Type="HOOK", TypeName=type_name,
                             SchemaHandlerPackage=f"s3://{bucket}/{key}")["RegistrationToken"]
    deadline, pause = time.monotonic() + 600, 2.0
    while True:
        reg = cf.describe_type_registration(RegistrationToken=token)
        if reg["ProgressStatus"] != "IN_PROGRESS":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"hook registration still IN_PROGRESS: {reg!r}")
        # Registration provisions the handler backend, which takes minutes; back off to 15 s.
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    assert reg["ProgressStatus"] == "COMPLETE", (
        f"hook registration ended {reg['ProgressStatus']!r}: {reg.get('Description')!r}")
    return reg["TypeVersionArn"]


def _versions(cf, type_name: str) -> list[dict]:
    rows, token = [], None
    while True:
        kw = {"NextToken": token} if token else {}
        page = cf.list_type_versions(Type="HOOK", TypeName=type_name, **kw)
        rows += page.get("TypeVersionSummaries", [])
        token = page.get("NextToken")
        if not token:
            return rows


def _deregister_hook(cf, type_name: str) -> None:
    """Deregister every non-default version, then the type; gone already is done."""
    try:
        for row in _versions(cf, type_name):
            if not row["IsDefaultVersion"]:
                cf.deregister_type(Arn=row["Arn"])
        cf.deregister_type(Type="HOOK", TypeName=type_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TypeNotFoundException":
            raise


def _template(default: dict) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Default": {"Type": "AWS::CloudFormation::HookDefaultVersion",
                                  "Properties": default}},
        "Outputs": {"DefaultRef": {"Value": {"Ref": "Default"}},
                    "DefaultArn": {"Value": {"Fn::GetAtt": ["Default", "Arn"]}}},
    })


def _default_row(cf, type_name: str) -> tuple:
    d = cf.describe_type(Type="HOOK", TypeName=type_name)
    return d["DefaultVersionId"], d["Visibility"]


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A HookDefaultVersion naming a version the hook never registered fails and rolls back.

    The registry default stays on the registered version, which the same template names to deploy.
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    org = re.sub(r"[^A-Za-z0-9]", "", ctx.unique_name("Hdvbad"))[:40]
    type_name = f"Sim2real::{org}::Hook"
    bucket = _package_bucket(ctx, s3)

    ctx.on_cleanup(lambda t=type_name: _deregister_hook(cf, t))
    only_arn = _register(cf, s3, bucket, type_name, "hook-1.zip")
    only_id = only_arn.rsplit("/", 1)[1]
    absent_id = f"{int(only_id) + 1:0{len(only_id)}d}"

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-hdv-bad-"),
                          _template({"TypeName": type_name, "VersionId": absent_id}))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"stack naming version {absent_id!r} ended {status!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Default")
    got = handler_reason(reason, ctx.account, type_name, org)
    # The registry's 404 for the missing version, which the handler classifies InternalFailure.
    want = (f"The version '{absent_id}' of Resource Type <name> cannot be found. (Service: "
            "CloudFormation, Status Code: 404, Request ID: <id>) (SDK Attempt Count: <n>)",
            "InternalFailure")
    assert got == want, f"handler reason {got!r}, expected {want!r}"

    # The refusal moved nothing: one version, still the default, by both registry reads.
    got = _default_row(cf, type_name)
    assert got == (only_id, "PRIVATE"), f"after the refusal the hook reads {got!r}"
    flags = [(v["VersionId"], v["IsDefaultVersion"]) for v in _versions(cf, type_name)]
    assert flags == [(only_id, True)], f"after the refusal the versions read {flags!r}"

    # Control, once the refused stack has released the hook: the same template naming the
    # registered version deploys and leaves it the default.
    delete_stack(cf, bad_id)
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-hdv-ok-"),
                           _template({"TypeName": type_name, "VersionId": only_id}))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}")
    got = _default_row(cf, type_name)
    assert got == (only_id, "PRIVATE"), f"the control left the hook reading {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
