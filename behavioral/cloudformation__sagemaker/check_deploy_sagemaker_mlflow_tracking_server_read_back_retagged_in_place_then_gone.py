"""deploy-sagemaker-mlflow-tracking-server-read-back-retagged-in-place-then-gone."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-sagemaker-mlflow-tracking-server-read-back-retagged-in-place-then-gone"
GROUP = "deploy"
SERVICES = ["cloudformation", "sagemaker"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 2400.0  # per stack: a tracking server can take over 25 minutes to delete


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
    """Assert ``fn()`` raises ``code`` exactly, and ``message`` exactly or as a full-match pattern.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        if isinstance(message, re.Pattern):
            ok = got[0] == code and got[1] is not None and message.fullmatch(got[1]) is not None
            assert ok, f"expected {code!r} matching {message.pattern!r}, got {got!r}"
        else:
            assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")



# ---- Check-specific: the template, then run(). ----

_WINDOW = "Tue:03:30"
_VERSION = "3.0"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _missing(arn):
    """ResourceNotFound whose message is the fixed prefix and a tracking-server ARN for this name."""
    name = re.escape(arn.rsplit("/", 1)[1])
    return ("ResourceNotFound", re.compile(
        r"Tracking Server with the following ARN does not exist: "
        r"arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:[0-9]{12}:mlflow-tracking-server/" + name))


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


def _empty_and_delete_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _artifact_bucket(ctx, s3, bucket):
    """A private bucket for the server's artifacts, tagged, emptied and deleted at the end."""
    kw = {}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kw)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})


def _server_role(ctx, iam, role, bucket):
    """A role SageMaker assumes, allowed only object access to the artifact bucket."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": role}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    bucket_arn = f"arn:{arn.split(':')[1]}:s3:::{bucket}"
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": bucket_arn},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
         "Resource": f"{bucket_arn}/*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="artifact-store",
                        PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="artifact-store"), "NoSuchEntity"))
    iam.get_waiter("role_exists").wait(RoleName=role, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    return arn


def _template(server, store_uri, role_arn, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Server": {"Type": "AWS::SageMaker::MlflowTrackingServer", "Properties": {
            "TrackingServerName": server,
            "ArtifactStoreUri": store_uri,
            "RoleArn": role_arn,
            "TrackingServerSize": "Small",
            "MlflowVersion": _VERSION,
            "AutomaticModelRegistration": False,
            "WeeklyMaintenanceWindowStart": _WINDOW,
            "Tags": [{"Key": "sim2real-label", "Value": label}],
        }}},
        "Outputs": {
            "ServerRef": {"Value": {"Ref": "Server"}},
            "ServerArn": {"Value": {"Fn::GetAtt": ["Server", "TrackingServerArn"]}},
        },
    })


def _server_fields(sm, server, want, what):
    """Describe ``server`` and assert every template property, its version and a running state."""
    got = sm.describe_mlflow_tracking_server(TrackingServerName=server)
    fields = {k: got.get(k) for k in want}
    assert fields == want, f"{what}: describe returned {fields!r}, expected {want!r}"
    assert got.get("MlflowVersion", "").split(".")[:2] == _VERSION.split("."), (
        f"{what}: MlflowVersion {got.get('MlflowVersion')!r} is not a {_VERSION} release"
    )
    # The model's statuses that are neither in progress, failed nor stopped: a running server.
    settled = sorted(v for v in sm.meta.service_model.shape_for("TrackingServerStatus").enum
                     if not v.endswith(("ing", "InProgress", "Failed", "Stopped")))
    assert got.get("TrackingServerStatus") in settled, (
        f"{what}: TrackingServerStatus {got.get('TrackingServerStatus')!r}, want one of {settled!r}"
    )
    return got


def _listed_names(sm):
    rows = paginate(sm, "list_mlflow_tracking_servers", "TrackingServerSummaries")
    return [r["TrackingServerName"] for r in rows]


def _own_tags(sm, arn):
    rows = paginate(sm, "list_tags", "Tags", ResourceArn=arn)
    return {t["Key"]: t["Value"] for t in rows}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation MLflow tracking server reads back through SageMaker with every property.

    Ref and the ARN GetAtt match SageMaker's list and describe; a tag-only update keeps the same
    server; deleting the stack leaves SageMaker reporting the server not found.
    """
    cf = ctx.client("cloudformation")
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    stack = ctx.unique_name("sim2real-cfnmlf-")
    server = ctx.unique_name("sim2real-mlf-")
    bucket = ctx.unique_name("sim2real-mlf-store-").lower()
    role = ctx.unique_name("sim2real-mlf-role-")

    _artifact_bucket(ctx, s3, bucket)
    role_arn = _server_role(ctx, iam, role, bucket)
    store_uri = f"s3://{bucket}/tracking"
    arn = f"arn:{role_arn.split(':')[1]}:sagemaker:{ctx.region}:{ctx.account}:" \
          f"mlflow-tracking-server/{server}"

    # The name is free before the stack claims it: reads and updates are refused alike.
    expect_error(lambda: sm.describe_mlflow_tracking_server(TrackingServerName=server),
                 *_missing(arn))
    expect_error(lambda: sm.update_mlflow_tracking_server(TrackingServerName=server,
                                                          WeeklyMaintenanceWindowStart=_WINDOW),
                 *_missing(arn))

    stack_id = create_stack(ctx, cf, stack, _template(server, store_uri, role_arn, "first"))
    id_shape = (rf"^arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
                rf"stack/{re.escape(stack)}/{_UUID}$")
    assert re.fullmatch(id_shape, stack_id), f"CreateStack returned a malformed id {stack_id!r}"
    status = wait_stack(cf, stack_id, timeout_s=2700.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    assert stack_id.split(":")[1] == arn.split(":")[1], f"stack partition differs: {stack_id!r}"

    listed = until(lambda: _listed_names(sm), lambda names: server in names)
    assert out["ServerRef"] == server and listed.count(server) == 1, (
        f"Ref {out['ServerRef']!r}, list holds the name {listed.count(server)} time(s)"
    )
    # A created server starts on its own, so it reads active with the template's properties.
    want = {"TrackingServerArn": arn, "TrackingServerName": server, "ArtifactStoreUri": store_uri,
            "RoleArn": role_arn, "TrackingServerSize": "Small",
            "AutomaticModelRegistration": False, "WeeklyMaintenanceWindowStart": _WINDOW,
            "IsActive": "Active"}
    got = _server_fields(sm, out["ServerRef"], want, "after create")
    assert out["ServerArn"] == arn, f"GetAtt TrackingServerArn {out['ServerArn']!r}, want {arn!r}"
    first_tags = until(lambda: _own_tags(sm, arn), lambda t: "sim2real-label" in t)
    # CloudFormation adds its own three tags beside the stack tag and the template's tag.
    stack_tags = {"aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
                  "aws:cloudformation:logical-id": "Server", "sim2real": stack}
    assert first_tags == {**stack_tags, "sim2real-label": "first"}, f"tags {first_tags!r}"

    # A tag-only change is an in-place update: same server, same creation time, new tag value.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(server, store_uri, role_arn, "second"))
    status = wait_stack(cf, stack_id, timeout_s=1800.0)
    assert status == "UPDATE_COMPLETE", (
        f"tag update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = _server_fields(sm, server, want, "after the tag update")
    assert after["CreationTime"] == got["CreationTime"], (
        f"after the tag update the server was created {after['CreationTime']!r}, "
        f"was {got['CreationTime']!r}"
    )
    second_tags = until(lambda: _own_tags(sm, arn), lambda t: t.get("sim2real-label") == "second")
    assert second_tags == {**stack_tags, "sim2real-label": "second"}, f"tags {second_tags!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: sm.describe_mlflow_tracking_server(TrackingServerName=server))
    expect_error(lambda: sm.describe_mlflow_tracking_server(TrackingServerName=server),
                 *_missing(arn))
    expect_error(lambda: sm.update_mlflow_tracking_server(TrackingServerName=server,
                                                          WeeklyMaintenanceWindowStart=_WINDOW),
                 *_missing(arn))
    gone = until(lambda: _listed_names(sm), lambda names: server not in names)
    assert server not in gone, f"{server} still listed after the stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
