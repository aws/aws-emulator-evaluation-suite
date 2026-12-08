"""deploy-kafkaconnect-customplugin-round-trip-and-delete."""
from __future__ import annotations

import hashlib
import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-kafkaconnect-customplugin-round-trip-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "kafkaconnect"]

# CloudFormation helpers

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


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_GONE = ("NotFoundException",
         "Invalid parameter customPluginArn: The requested resource doesn’t exist.")
# The id after custom-plugin/<name>/: a lowercase UUID, then a hyphen and a decimal suffix.
_PLUGIN_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9]+"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _plugin_archive(marker: str) -> bytes:
    """A ZIP holding one JAR whose manifest carries ``marker``, so every run uploads new bytes."""
    jar = io.BytesIO()
    with zipfile.ZipFile(jar, "w") as inner:
        inner.writestr("META-INF/MANIFEST.MF",
                       f"Manifest-Version: 1.0\nImplementation-Version: {marker}\n")
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as zf:
        zf.writestr("lib/connector-stub.jar", jar.getvalue())
    return outer.getvalue()


def _template(name, description, bucket, key, tag_value):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Plugin": {"Type": "AWS::KafkaConnect::CustomPlugin", "Properties": {
            "Name": name,
            "Description": description,
            "ContentType": "ZIP",
            "Location": {"S3Location": {
                "BucketArn": {"Fn::Sub": f"arn:${{AWS::Partition}}:s3:::{bucket}"},
                "FileKey": key,
            }},
            "Tags": [{"Key": "sim2real-plugin", "Value": tag_value}],
        }}},
        "Outputs": {
            "PluginRef": {"Value": {"Ref": "Plugin"}},
            "PluginArn": {"Value": {"Fn::GetAtt": ["Plugin", "CustomPluginArn"]}},
        },
    })


def _reasons(cf, stack_id):
    """Each failed or rollback event of the stack as ``(logical id, status, reason)``."""
    return [(e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
            for e in stack_events(cf, stack_id)
            if "FAILED" in e["ResourceStatus"] or "ROLLBACK" in e["ResourceStatus"]]


def _listed_arns(kc, name):
    plugins = paginate(kc, "list_custom_plugins", "customPlugins", namePrefix=name)
    return [p["customPluginArn"] for p in plugins if p["name"] == name]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation MSK Connect custom plugin reads back through KafkaConnect, then deletes.

    Ref, GetAtt and every property match; the file digest is of the bytes at create time, a tag
    update keeps the same plugin, and deleting the stack removes it.
    """
    cf = ctx.client("cloudformation")
    kc = ctx.client("kafkaconnect")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-cfnkcp-rt-")
    plugin = ctx.unique_name("sim2real-cfnkcp-rt-p-")
    bucket = ctx.unique_name("sim2real-cfnkcp-rt-b-").lower()
    key = "plugins/connector.zip"
    description = "sim2real custom plugin declared in a stack"

    # us-east-1 is the one Region where CreateBucket refuses a LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    archive = _plugin_archive(str(uuid.uuid4()))
    s3.put_object(Bucket=bucket, Key=key, Body=archive)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))

    stack_id = create_stack(ctx, cf, stack, _template(plugin, description, bucket, key, "first"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {_reasons(cf, stack_id)!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    arn_prefix = f"arn:{partition}:kafkaconnect:{ctx.region}:{ctx.account}:custom-plugin/{plugin}/"

    # Ref against an independent list by the declared name, polled until the plugin appears.
    listed = until(lambda: _listed_arns(kc, plugin), bool)
    assert listed == [out["PluginRef"]], (
        f"ListCustomPlugins found {len(listed)} plugin(s) named as declared; Ref matches: "
        f"{out['PluginRef'] in listed}"
    )
    plugin_arn = listed[0]
    assert out["PluginArn"] == plugin_arn, "GetAtt CustomPluginArn differs from Ref"
    arn_form = re.escape(arn_prefix) + _PLUGIN_ID
    assert re.fullmatch(arn_form, plugin_arn), (
        f"plugin ARN is not {arn_prefix.replace(ctx.account, '<account>')}<uuid>-<n>; its id "
        f"part reads {re.sub(r'[0-9a-f]', 'h', plugin_arn.rpartition('/')[2])!r}"
    )

    desc = kc.describe_custom_plugin(customPluginArn=plugin_arn)
    revision = desc["latestRevision"]
    got = {
        "name": desc["name"],
        "description": desc["description"],
        "state": desc["customPluginState"],
        "contentType": revision["contentType"],
        "location": revision["location"],
        "fileMd5": revision["fileDescription"]["fileMd5"],
        "fileSize": revision["fileDescription"]["fileSize"],
        "revision": revision["revision"],
    }
    want = {
        "name": plugin,
        "description": description,
        "state": "ACTIVE",
        "contentType": "ZIP",
        "location": {"s3Location": {"bucketArn": bucket_arn, "fileKey": key}},
        "fileMd5": hashlib.md5(archive).hexdigest(),
        "fileSize": len(archive),
        "revision": 1,
    }
    assert got == want, f"DescribeCustomPlugin {got!r}, expected {want!r}"

    plugin_tags = kc.list_tags_for_resource(resourceArn=plugin_arn)["tags"]
    system = {"aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
              "aws:cloudformation:logical-id": "Plugin", "sim2real": stack}
    assert plugin_tags == {**system, "sim2real-plugin": "first"}, (
        f"tag keys {sorted(plugin_tags)!r}, sim2real-plugin={plugin_tags.get('sim2real-plugin')!r}"
    )

    # The plugin holds a copy: replacing the S3 object leaves its file digest as it was.
    s3.put_object(Bucket=bucket, Key=key, Body=_plugin_archive(str(uuid.uuid4())))
    later = kc.describe_custom_plugin(customPluginArn=plugin_arn)["latestRevision"]
    assert later["fileDescription"] == {"fileMd5": want["fileMd5"], "fileSize": len(archive)}, (
        f"after the object was replaced the plugin file reads {later['fileDescription']!r}"
    )

    # Tags update in place: the same ARN and creation time, the new tag value.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(plugin, description, bucket, key, "second"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"tag update ended {status!r}"
    assert stack_outputs(cf, stack_id)["PluginRef"] == plugin_arn, "tag update replaced the plugin"
    retagged = until(lambda: kc.list_tags_for_resource(resourceArn=plugin_arn)["tags"],
                     lambda t: t.get("sim2real-plugin") != "first")
    assert retagged == {**system, "sim2real-plugin": "second"}, (
        f"tag keys {sorted(retagged)!r}, sim2real-plugin={retagged.get('sim2real-plugin')!r}"
    )
    again = kc.describe_custom_plugin(customPluginArn=plugin_arn)
    assert again["creationTime"] == desc["creationTime"], "tag update changed the creation time"

    delete_stack(cf, stack_id)
    until_raises(lambda: kc.describe_custom_plugin(customPluginArn=plugin_arn), timeout_s=180.0)
    expect_error(lambda: kc.describe_custom_plugin(customPluginArn=plugin_arn), *_GONE)
    expect_error(lambda: kc.delete_custom_plugin(customPluginArn=plugin_arn), *_GONE)
    remaining = until(lambda: _listed_arns(kc, plugin), lambda arns: not arns)
    assert remaining == [], f"ListCustomPlugins still lists {len(remaining)} plugin(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
