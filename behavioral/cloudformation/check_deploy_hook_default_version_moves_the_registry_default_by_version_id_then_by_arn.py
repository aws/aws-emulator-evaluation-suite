"""deploy-hook-default-version-moves-the-registry-default-by-version-id-then-by-arn."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-hook-default-version-moves-the-registry-default-by-version-id-then-by-arn"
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


def _listed(cf, type_name: str) -> list[tuple]:
    rows = paginate(cf, "list_types", "TypeSummaries", Visibility="PRIVATE", Type="HOOK",
                    Filters={"TypeNamePrefix": type_name})
    return [(r["TypeArn"], r["DefaultVersionId"]) for r in rows if r["TypeName"] == type_name]


def _default_row(cf, type_name: str) -> tuple:
    d = cf.describe_type(Type="HOOK", TypeName=type_name)
    return d["DefaultVersionId"], d["Visibility"]


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's HookDefaultVersion makes the named version of a private hook its registry default.

    Of three registered versions the stack sets the second by TypeName and VersionId, then the third
    by TypeVersionArn; the registry follows each move, and the delete leaves the third default.
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    org = re.sub(r"[^A-Za-z0-9]", "", ctx.unique_name("Hdv"))[:40]
    type_name = f"Sim2real::{org}::Hook"
    bucket = _package_bucket(ctx, s3)

    ctx.on_cleanup(lambda t=type_name: _deregister_hook(cf, t))
    first_arn = _register(cf, s3, bucket, type_name, "hook-1.zip")
    second_arn = _register(cf, s3, bucket, type_name, "hook-2.zip")
    third_arn = _register(cf, s3, bucket, type_name, "hook-3.zip")
    first_id, second_id, third_id = (
        a.rsplit("/", 1)[1] for a in (first_arn, second_arn, third_arn))
    assert len({first_id, second_id, third_id}) == 3, (
        f"three registrations yield versions {first_id!r}, {second_id!r}, {third_id!r}")
    assert _default_row(cf, type_name) == (first_id, "PRIVATE"), (
        f"before any stack the hook reads {_default_row(cf, type_name)!r}, expected {first_id!r}")

    stack = ctx.unique_name("sim2real-hdv-")
    stack_id = create_stack(ctx, cf, stack, _template({"TypeName": type_name,
                                                       "VersionId": second_id}))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    # Ref and Arn name the hook itself: the version-free prefix of each version's ARN, as the
    # private-type listing reports it beside its default version.
    type_arn = second_arn.rsplit("/", 1)[0]
    listed = until(lambda: _listed(cf, type_name), lambda r: r == [(type_arn, second_id)])
    assert listed == [(type_arn, second_id)], f"ListTypes rows for the hook {listed!r}"
    out = stack_outputs(cf, stack_id)
    assert out == {"DefaultRef": type_arn, "DefaultArn": type_arn}, (
        f"outputs {out!r}, expected Ref and Arn {type_arn!r}")

    got = until(lambda: _default_row(cf, type_name), lambda r: r[0] == second_id)
    assert got == (second_id, "PRIVATE"), f"DescribeType default {got!r}, expected {second_id!r}"
    flags = sorted((v["Arn"], v["IsDefaultVersion"]) for v in _versions(cf, type_name))
    assert flags == sorted([(first_arn, False), (second_arn, True), (third_arn, False)]), (
        f"ListTypeVersions default flags {flags!r} after the stack chose the second version")
    by_arn = cf.describe_type(Arn=second_arn)
    assert (by_arn["IsDefaultVersion"], by_arn["TypeName"], by_arn["Type"]) == (
        True, type_name, "HOOK"), f"the chosen version reads {by_arn!r}"

    # The update names a version that is neither the registration default nor the stack's last.
    cf.update_stack(StackName=stack_id, TemplateBody=_template({"TypeVersionArn": third_arn}))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    got = until(lambda: _default_row(cf, type_name), lambda r: r[0] == third_id)
    assert got == (third_id, "PRIVATE"), f"after the update the default is {got!r}"
    flags = sorted((v["Arn"], v["IsDefaultVersion"]) for v in _versions(cf, type_name))
    assert flags == sorted([(first_arn, False), (second_arn, False), (third_arn, True)]), (
        f"ListTypeVersions default flags {flags!r} after the update chose the third version")
    listed = until(lambda: _listed(cf, type_name), lambda r: r == [(type_arn, third_id)])
    assert listed == [(type_arn, third_id)], f"ListTypes rows after the update {listed!r}"
    out = stack_outputs(cf, stack_id)
    assert out == {"DefaultRef": type_arn, "DefaultArn": type_arn}, (
        f"outputs after the update {out!r}, expected Ref and Arn {type_arn!r}")

    delete_stack(cf, stack_id)
    got = _default_row(cf, type_name)
    assert got == (third_id, "PRIVATE"), f"after the stack delete the hook reads {got!r}"
    flags = sorted((v["Arn"], v["IsDefaultVersion"]) for v in _versions(cf, type_name))
    assert flags == sorted([(first_arn, False), (second_arn, False), (third_arn, True)]), (
        f"after the stack delete the versions read {flags!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
