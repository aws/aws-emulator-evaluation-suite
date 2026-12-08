"""deploy-module-version-registers-a-module-that-a-stack-expands-then-deprecates-on-delete."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-module-version-registers-a-module-that-a-stack-expands-then-deprecates-on-delete"
GROUP = "deploy"
SERVICES = ["cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})


_DELETE_BUDGET_S = 600.0  # per-stack delete deadline, seconds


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


# ---- Check-specific: the template, then run(). ----

_PACKAGE_KEY = "modules/beacon-v1.zip"
_MODULE_DESCRIPTION = "Beacon module: one wait-condition handle labelled by its Flavour parameter"


def _fragment():
    """The module's template fragment: a Flavour parameter feeding one handle's Metadata."""
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": "Beacon fragment",
        "Parameters": {"Flavour": {"Type": "String", "Description": "Label written to the beacon"}},
        "Resources": {"Beacon": {
            "Type": "AWS::CloudFormation::WaitConditionHandle",
            "Metadata": {"Flavour": {"Ref": "Flavour"}, "Origin": "beacon-module"},
        }},
    }


def _module_package(module_name):
    """A module package: schema.json naming the module plus its fragment under fragments/."""
    schema = {
        "typeName": module_name,
        "description": _MODULE_DESCRIPTION,
        "properties": {
            "Parameters": {"type": "object", "properties": {"Flavour": {
                "type": "object",
                "properties": {"Type": {"type": "string"}, "Description": {"type": "string"}},
            }}},
            "Resources": {"type": "object", "properties": {"Beacon": {
                "type": "object", "properties": {"Type": {"type": "string"}},
            }}},
        },
        "additionalProperties": True,
    }
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("schema.json", json.dumps(schema, indent=1))
        archive.writestr("fragments/beacon.json", json.dumps(_fragment(), indent=1))
    return blob.getvalue()


def _package_bucket(ctx, s3, partition, bucket, module_name):
    """A private bucket holding the package, readable by CloudFormation for this account only."""
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)

    def _drop_bucket():
        try:
            for obj in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop_bucket)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_object(Bucket=bucket, Key=_PACKAGE_KEY, Body=_module_package(module_name))
    readers = ["cloudformation.amazonaws.com", "resources.cloudformation.amazonaws.com"]
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "RegistryReadsThePackage", "Effect": "Allow",
            "Principal": {"Service": readers},
            "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))


def _register_template(module_name, package_uri):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Beacons": {"Type": "AWS::CloudFormation::ModuleVersion", "Properties": {
            "ModuleName": module_name, "ModulePackage": package_uri,
        }}},
        "Outputs": {
            "VersionRef": {"Value": {"Ref": "Beacons"}},
            "ModuleArn": {"Value": {"Fn::GetAtt": ["Beacons", "Arn"]}},
            "VersionId": {"Value": {"Fn::GetAtt": ["Beacons", "VersionId"]}},
            "Visibility": {"Value": {"Fn::GetAtt": ["Beacons", "Visibility"]}},
            "Description": {"Value": {"Fn::GetAtt": ["Beacons", "Description"]}},
        },
    })


def _consumer_template(module_name, flavour):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Lamp": {"Type": module_name, "Properties": {"Flavour": flavour}}},
    })


def _module_versions(cf, module_name):
    """Every LIVE version row of the module, across all ListTypeVersions pages."""
    rows, kw = [], {"Type": "MODULE", "TypeName": module_name}
    while True:
        page = cf.list_type_versions(**kw)
        rows += page.get("TypeVersionSummaries", [])
        if not page.get("NextToken"):
            return rows
        kw["NextToken"] = page["NextToken"]


def _forget_module(cf, module_name):
    """Deregister whatever of the module still exists; an absent type is already gone."""
    try:
        versions = _module_versions(cf, module_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "TypeNotFoundException":
            return
        raise
    for row in versions:
        if not row.get("IsDefaultVersion"):
            cf.deregister_type(Arn=row["Arn"])
    try:
        cf.deregister_type(Type="MODULE", TypeName=module_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TypeNotFoundException":
            raise


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack-declared ModuleVersion registers a private module that another stack expands.

    The registry reads back the template's name, Ref and GetAtt values; a consumer's resource
    carries the module hierarchy and parameter; deleting the stack deprecates the version.
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    tag = ctx.unique_name("")
    token = tag[-12:]
    module_name = f"Sim2real::Beacon{token}::Lamp::MODULE"
    bucket = f"sim2real-cfnmod-{tag}".lower()
    flavour = f"amber-{token}"

    ctx.on_cleanup(lambda: _forget_module(cf, module_name))
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    _package_bucket(ctx, s3, caller.split(":")[1], bucket, module_name)
    package_uri = f"s3://{bucket}/{_PACKAGE_KEY}"

    reg_id = create_stack(ctx, cf, f"sim2real-cfnmod-reg-{tag}",
                          _register_template(module_name, package_uri))
    status = wait_stack(cf, reg_id, timeout_s=420.0)
    assert status == "CREATE_COMPLETE", (
        f"registering stack ended {status!r}: {decisive_rows(stack_events(cf, reg_id))!r}")
    out = stack_outputs(cf, reg_id)
    partition = reg_id.split(":")[1]
    type_arn = (f"arn:{partition}:cloudformation:{ctx.region}:{ctx.account}:type/module/"
                f"{module_name.replace('::', '-')}")
    version_arn = f"{type_arn}/{out['VersionId']}"
    assert out["VersionRef"] == version_arn, f"Ref {out['VersionRef']!r}, expected {version_arn!r}"
    physical = cf.describe_stack_resource(StackName=reg_id, LogicalResourceId="Beacons")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == version_arn, (
        f"physical id {physical['StackResourceDetail']['PhysicalResourceId']!r}")
    got_atts = {k: out[k] for k in ("ModuleArn", "Visibility", "Description")}
    # GetAtt Arn answers the version's ARN, the same value as Ref.
    want_atts = {"ModuleArn": version_arn, "Visibility": "PRIVATE", "Description": _MODULE_DESCRIPTION}
    assert got_atts == want_atts, f"GetAtt values {got_atts!r}, expected {want_atts!r}"

    # Ref against an independent, paginated list of the module's versions.
    listed = until(lambda: [v for v in _module_versions(cf, module_name)
                            if v["Arn"] == version_arn], bool)
    rows = [(v["TypeName"], v["Type"], v["VersionId"], v.get("IsDefaultVersion")) for v in listed]
    assert rows == [(module_name, "MODULE", out["VersionId"], True)], f"listed versions {rows!r}"

    described = cf.describe_type(Arn=version_arn)
    seen = {k: described.get(k) for k in (
        "Arn", "Type", "TypeName", "Visibility", "DeprecatedStatus", "IsDefaultVersion",
        "Description")}
    want = {"Arn": version_arn, "Type": "MODULE", "TypeName": module_name, "Visibility": "PRIVATE",
            "DeprecatedStatus": "LIVE", "IsDefaultVersion": True,
            "Description": _MODULE_DESCRIPTION}
    assert seen == want, f"DescribeType reads {seen!r}, expected {want!r}"
    schema = json.loads(described["Schema"])
    assert schema.get("typeName") == module_name, f"registered schema names {schema.get('typeName')!r}"

    # The module in use: a consumer stack expands it into the fragment's handle.
    # A template naming a module only deploys with the expansion acknowledged.
    use_id = create_stack(ctx, cf, f"sim2real-cfnmod-use-{tag}",
                          _consumer_template(module_name, flavour),
                          Capabilities=["CAPABILITY_AUTO_EXPAND"])
    status = wait_stack(cf, use_id)
    assert status == "CREATE_COMPLETE", (
        f"consumer stack ended {status!r}: {decisive_rows(stack_events(cf, use_id))!r}")
    resources = paginate(cf, "list_stack_resources", "StackResourceSummaries", StackName=use_id)
    expanded = [(r["LogicalResourceId"], r["ResourceType"], r["ResourceStatus"],
                 r.get("ModuleInfo")) for r in resources]
    want_expanded = [("LampBeacon", "AWS::CloudFormation::WaitConditionHandle", "CREATE_COMPLETE",
                      {"TypeHierarchy": module_name, "LogicalIdHierarchy": "Lamp"})]
    assert expanded == want_expanded, f"consumer resources {expanded!r}"
    processed = cf.get_template(StackName=use_id, TemplateStage="Processed")["TemplateBody"]
    assert isinstance(processed, dict), f"processed template is not JSON: {processed!r}"
    meta = processed["Resources"]["LampBeacon"].get("Metadata")
    # The expansion substitutes the property for the parameter and stamps the module's lineage.
    want_meta = {"Flavour": flavour, "Origin": "beacon-module", "AWS::Cloudformation::Module": {
        "TypeHierarchy": module_name, "LogicalIdHierarchy": "Lamp"}}
    assert meta == want_meta, f"expanded Metadata {meta!r}, expected {want_meta!r}"

    def _listed(status):
        """This module's name wherever it appears among private MODULE types under ``status``."""
        rows = paginate(cf, "list_types", "TypeSummaries", Visibility="PRIVATE", Type="MODULE",
                        DeprecatedStatus=status)
        return [t["TypeName"] for t in rows if t["TypeName"] == module_name]

    # Control: while the registering stack stands, the same LIVE listing names the module.
    live_before = until(lambda: _listed("LIVE"), bool)
    assert live_before == [module_name], f"the registered module lists as LIVE {live_before!r}"

    # Deleting the registering stack deprecates the version: the type leaves LIVE for DEPRECATED.
    delete_stack(cf, use_id)
    delete_stack(cf, reg_id)
    after = until(lambda: cf.describe_type(Arn=version_arn),
                  lambda d: d.get("DeprecatedStatus") == "DEPRECATED")
    got = (after["TypeName"], after["Type"], after["DeprecatedStatus"])
    assert got == (module_name, "MODULE", "DEPRECATED"), f"deleted module version reads {got!r}"
    still = until(lambda: _listed("LIVE"), lambda names: not names)
    assert still == [], f"the deprecated module still lists as LIVE: {still!r}"
    deprecated = until(lambda: _listed("DEPRECATED"), bool)
    assert deprecated == [module_name], f"the module lists as DEPRECATED {deprecated!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
