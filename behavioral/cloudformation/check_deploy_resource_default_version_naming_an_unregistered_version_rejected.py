"""deploy-resource-default-version-naming-an-unregistered-version-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-resource-default-version-naming-an-unregistered-version-rejected"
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


# ---- Check-specific: the private type's two versions, the template, then run(). ----


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gadget_schema(type_name, with_label):
    """A minimal resource schema; the second version adds an optional Label property."""
    props = {"GadgetId": {"type": "string", "description": "Identifier of the gadget"},
             "Size": {"type": "integer", "description": "Size of the gadget"}}
    if with_label:
        props["Label"] = {"type": "string", "description": "Free-form label"}
    perms = {"permissions": []}
    return {
        "typeName": type_name,
        "description": "A gadget whose handlers are never invoked by this check",
        "properties": props,
        "additionalProperties": False,
        "readOnlyProperties": ["/properties/GadgetId"],
        "primaryIdentifier": ["/properties/GadgetId"],
        "handlers": {h: dict(perms) for h in ("create", "read", "update", "delete", "list")},
    }


def _package(type_name, schema):
    """The registry's package: schema.json, .rpdk-config and a zipped Python handler."""
    code = io.BytesIO()
    with zipfile.ZipFile(code, "w") as inner:
        inner.writestr("gadget.py", "def entry(event, context):\n"
                                    "    return {'status': 'FAILED', 'errorCode': 'NotUpdatable',"
                                    " 'message': 'gadget stub'}\n")
    config = {"artifact_type": "RESOURCE", "typeName": type_name, "language": "python312",
              "runtime": "python3.12", "entrypoint": "gadget.entry",
              "testEntrypoint": "gadget.entry", "settings": {"protocolVersion": "2.0.0"}}
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as outer:
        outer.writestr("schema.json", json.dumps(schema))
        outer.writestr(".rpdk-config", json.dumps(config))
        outer.writestr("ResourceProvider.zip", code.getvalue())
    return out.getvalue()


def _package_bucket(ctx, s3, partition):
    """A private bucket the registry's service principal may read packages from."""
    bucket = ctx.unique_name("sim2real-cfnrdvneg-pkg-").lower()
    conf = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **conf)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    principal = {"Service": "resources.cloudformation.amazonaws.com"}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": principal, "Action": "s3:GetObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/*"},
            {"Effect": "Allow", "Principal": principal, "Action": "s3:GetBucketLocation",
             "Resource": f"arn:{partition}:s3:::{bucket}"},
        ],
    }))
    return bucket


def _empty_bucket_then_delete(s3, bucket):
    keys = [{"Key": o["Key"]} for o in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket)]
    if keys:
        errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors", [])
        assert not errors, f"DeleteObjects left objects behind: {errors!r}"
    s3.delete_bucket(Bucket=bucket)


def _deregister_all(cf, type_name):
    """Deregister every non-default version, then the type itself."""
    default = cf.describe_type(Type="RESOURCE", TypeName=type_name)["DefaultVersionId"]
    for version in _versions(cf, Type="RESOURCE", TypeName=type_name):
        if version["VersionId"] != default:
            cf.deregister_type(Arn=version["Arn"])
    cf.deregister_type(Type="RESOURCE", TypeName=type_name)


def _register(ctx, cf, s3, bucket, type_name, schema, key, cleanup):
    """RegisterType from a package in ``bucket``; return the COMPLETE registration."""
    s3.put_object(Bucket=bucket, Key=key, Body=_package(type_name, schema))
    token = cf.register_type(Type="RESOURCE", TypeName=type_name,
                             SchemaHandlerPackage=f"s3://{bucket}/{key}")["RegistrationToken"]
    if cleanup:
        ctx.on_cleanup(_teardown(lambda: _deregister_all(cf, type_name),
                                 "TypeNotFoundException"))
    deadline, pause = time.monotonic() + 420.0, 2.0
    while True:
        reg = cf.describe_type_registration(RegistrationToken=token)
        if reg["ProgressStatus"] != "IN_PROGRESS":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"registration of {type_name} still IN_PROGRESS: {reg!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    assert reg["ProgressStatus"] == "COMPLETE", (
        f"registering {key} ended {reg['ProgressStatus']!r}: {reg.get('Description')!r}")
    return reg


def _versions(cf, **which):
    """Every ListTypeVersions summary of the type, all pages."""
    out, token = [], None
    while True:
        page = cf.list_type_versions(**which, **({"NextToken": token} if token else {}))
        out.extend(page.get("TypeVersionSummaries", []))
        token = page.get("NextToken")
        if not token:
            return out


def _defaults(cf, arn):
    """The version ids ListTypeVersions marks IsDefaultVersion."""
    return sorted(v["VersionId"] for v in _versions(cf, Arn=arn) if v.get("IsDefaultVersion"))


def _template(version):
    """One ResourceDefaultVersion; ``version`` is its Properties (either documented form)."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Pick": {"Type": "AWS::CloudFormation::ResourceDefaultVersion",
                               "Properties": version}},
        "Outputs": {"PickRef": {"Value": {"Ref": "Pick"}},
                    "PickArn": {"Value": {"Fn::GetAtt": ["Pick", "Arn"]}}},
    })


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ResourceDefaultVersion naming a version the type never registered fails and rolls back.

    The registry default is unchanged; the same template naming the registered version moves it.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudformation-resourcedefaultversion.html
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    bad_stack = ctx.unique_name("sim2real-cfnrdvneg-bad-")
    good_stack = ctx.unique_name("sim2real-cfnrdvneg-ok-")
    suffix = "".join(c for c in ctx.unique_name("n") if c.isalnum())[-24:]
    type_name = f"Sim2real{suffix}::Rdv::Gizmo"
    partition = cf.meta.partition

    bucket = _package_bucket(ctx, s3, partition)
    first = _register(ctx, cf, s3, bucket, type_name, _gadget_schema(type_name, False),
                      "gizmo-first.zip", cleanup=True)
    second = _register(ctx, cf, s3, bucket, type_name, _gadget_schema(type_name, True),
                       "gizmo-second.zip", cleanup=False)
    type_arn = first["TypeArn"]
    v1 = first["TypeVersionArn"].rsplit("/", 1)[1]
    v2 = second["TypeVersionArn"].rsplit("/", 1)[1]
    registered = sorted(v["VersionId"] for v in _versions(cf, Arn=type_arn))
    assert registered == sorted([v1, v2]), f"registered versions are {registered!r}"
    # A well-formed version id one past anything this type has registered.
    unregistered = f"{int(max(v1, v2)) + 7:08d}"

    bad_id = create_stack(ctx, cf, bad_stack,
                          _template({"TypeName": type_name, "VersionId": unregistered}))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", (
        f"stack naming version {unregistered} ended {status!r}, expected ROLLBACK_COMPLETE")
    events = stack_events(cf, bad_id)
    got = handler_reason(failed_reason(events, "Pick"), ctx.account, type_name)
    sentence = f"The version '{unregistered}' of Resource Type <name> cannot be found."
    assert got[1] == "NotFound", f"HandlerErrorCode was {got[1]!r}, expected 'NotFound'"
    assert got[0].startswith(sentence), f"refusal was {got[0]!r}, expected it to open {sentence!r}"
    kept = cf.describe_type(Arn=type_arn)["DefaultVersionId"]
    assert kept == v1, f"default after the refused stack is {kept!r}, expected {v1!r}"
    marked = _defaults(cf, type_arn)
    assert marked == [v1], f"ListTypeVersions marks {marked!r} default after the refusal"
    listed = sorted(v["VersionId"] for v in _versions(cf, Arn=type_arn))
    assert listed == sorted([v1, v2]), f"the refusal changed the version list: {listed!r}"

    good_id = create_stack(ctx, cf, good_stack,
                           _template({"TypeName": type_name, "VersionId": v2}))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}")
    moved = until(lambda: cf.describe_type(Arn=type_arn), lambda d: d["DefaultVersionId"] == v2)
    assert moved["DefaultVersionId"] == v2, f"control left default {moved['DefaultVersionId']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
