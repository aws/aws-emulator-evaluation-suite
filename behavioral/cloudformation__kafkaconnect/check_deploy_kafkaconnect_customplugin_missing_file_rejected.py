"""deploy-kafkaconnect-customplugin-missing-file-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-kafkaconnect-customplugin-missing-file-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "kafkaconnect"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline, seconds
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


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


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

_REFUSED = (
    "Invalid parameter s3Location: Could not access the specified custom plugin file. "
    "Make sure the bucket is in the same region, the file exists and you have access to it.",
    "InvalidRequest",
)
# The handler's own framing around the service message: a code prefix and the SDK's suffixes.
_FRAMING = re.compile(
    r"^(?:Invalid request provided: )?(?P<core>.+?)"
    r"(?: \(Service: [^()]*\))?(?: \(SDK Attempt Count: [^()]*\))?$",
    re.DOTALL,
)


def _service_message(message):
    """The KafkaConnect message inside a handler reason, without the handler's framing."""
    return _FRAMING.match(message)["core"]
_PLUGIN_GONE = (
    "NotFoundException",
    "Invalid parameter customPluginArn: The requested resource doesn’t exist.",
)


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


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("empty-plugin/README.txt", "No connector classes.\n")
    return buf.getvalue()


def _plugin_template(plugin_name, bucket, key):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Plugin": {"Type": "AWS::KafkaConnect::CustomPlugin", "Properties": {
            "Name": plugin_name,
            "Description": f"sim2real plugin {plugin_name}",
            "ContentType": "ZIP",
            "Location": {"S3Location": {
                "BucketArn": {"Fn::Sub": f"arn:${{AWS::Partition}}:s3:::{bucket}"},
                "FileKey": key,
            }},
        }}},
        "Outputs": {"PluginArn": {"Value": {"Fn::GetAtt": ["Plugin", "CustomPluginArn"]}}},
    })


def _plugins_named(kc, name):
    listed = paginate(kc, "list_custom_plugins", "customPlugins", namePrefix=name)
    return [p for p in listed if p["name"] == name]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation MSK Connect custom plugin whose S3 file is absent fails and rolls back.

    The handler refuses the missing key and no plugin exists, while the same template naming the
    uploaded key deploys an ACTIVE plugin that kafkaconnect describes at that location.
    """
    cf = ctx.client("cloudformation")
    kc = ctx.client("kafkaconnect")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-cfnkc-miss-").lower()
    if ctx.region == "us-east-1":  # the one Region that refuses an explicit LocationConstraint
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    present = "uploaded/plugin.zip"
    s3.put_object(Bucket=bucket, Key=present, Body=_archive())
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=present), "NoSuchBucket"))

    # Positive control: the same template naming the key that was uploaded.
    good_name = ctx.unique_name("sim2real-cfnkc-plgood-")
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnkc-goodst-"),
                           _plugin_template(good_name, bucket, present))
    status = wait_stack(cf, good_id, timeout_s=600)
    assert status == "CREATE_COMPLETE", f"control plugin stack ended {status!r}"
    plugin_arn = cf.describe_stacks(StackName=good_id)["Stacks"][0]["Outputs"][0]["OutputValue"]
    listed = until(lambda: _plugins_named(kc, good_name), bool)
    assert [p["customPluginArn"] for p in listed] == [plugin_arn], (
        f"ListCustomPlugins lists {len(listed)} plugin(s) named {good_name!r}"
    )
    got = kc.describe_custom_plugin(customPluginArn=plugin_arn)
    latest = got["latestRevision"]
    seen = (got["name"], got["customPluginState"], latest["contentType"],
            latest["location"]["s3Location"]["bucketArn"].rsplit(":", 1)[1],
            latest["location"]["s3Location"]["fileKey"], latest.get("description"))
    want = (good_name, "ACTIVE", "ZIP", bucket, present, f"sim2real plugin {good_name}")
    assert seen == want, f"control plugin reads {seen!r}, expected {want!r}"

    bad_name = ctx.unique_name("sim2real-cfnkc-plbad-")
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnkc-badst-"),
                          _plugin_template(bad_name, bucket, "never-uploaded/plugin.zip"))
    status = wait_stack(cf, bad_id, timeout_s=600)
    assert status == "ROLLBACK_COMPLETE", f"missing-file plugin stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Plugin")
    message, code = handler_reason(reason, ctx.account, bad_name, bucket)
    got_reason = (_service_message(message), code)
    assert got_reason == _REFUSED, f"handler reason {got_reason!r}, expected {_REFUSED!r}"
    leaked = _plugins_named(kc, bad_name)
    assert leaked == [], f"{len(leaked)} plugin(s) named after the refused one are listed"

    # The control plugin goes with its stack.
    delete_stack(cf, good_id)
    until_raises(lambda: kc.describe_custom_plugin(customPluginArn=plugin_arn), timeout_s=300)
    expect_error(lambda: kc.describe_custom_plugin(customPluginArn=plugin_arn), *_PLUGIN_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
