"""deploy-s3-table-integration-round-trip-then-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-s3-table-integration-round-trip-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "observabilityadmin"]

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


def _integration_template(role_name, label):
    """A logs-trusted writer role and the account's S3 Tables integration that names it."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "logs.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}},
        }],
    }
    write = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "logs:integrateWithS3Table",
            "Resource": {"Fn::Sub": "arn:${AWS::Partition}:logs:${AWS::Region}:"
                                    "${AWS::AccountId}:log-group:*"},
        }],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "WriterRole": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": role_name,
                "AssumeRolePolicyDocument": trust,
                "Policies": [{"PolicyName": "table-writer", "PolicyDocument": write}],
            }},
            "TableIntegration": {"Type": "AWS::ObservabilityAdmin::S3TableIntegration",
                                 "Properties": {
                "Encryption": {"SseAlgorithm": "AES256"},
                "RoleArn": {"Fn::GetAtt": ["WriterRole", "Arn"]},
                "Tags": [{"Key": "sim2real-s3ti-label", "Value": label}],
            }},
        },
        "Outputs": {
            "IntegrationRef": {"Value": {"Ref": "TableIntegration"}},
            "IntegrationArn": {"Value": {"Fn::GetAtt": ["TableIntegration", "Arn"]}},
            "WriterRoleArn": {"Value": {"Fn::GetAtt": ["WriterRole", "Arn"]}},
        },
    })


def _listed_arns(obs):
    return [s["Arn"] for s in paginate(obs, "list_s3_table_integrations", "IntegrationSummaries")]


def _tags(obs, arn):
    return {k: v for k, v in obs.list_tags_for_resource(ResourceARN=arn)["Tags"].items()
            if not k.startswith("aws:")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control",
      "resource:account-singleton:logs-s3-table-integration")
def run(ctx) -> None:
    """A stack's S3 Tables integration reads back through Observability Admin by its Ref.

    Role, encryption, tags and ARN match; a tag update keeps the same integration, and deleting the
    stack makes the integration unreadable and undeletable by that ARN.
    """
    cf = ctx.client("cloudformation")
    obs = ctx.client("observabilityadmin")
    stack = ctx.unique_name("sim2real-cfns3ti-rt-")
    role_name = ctx.unique_name("sim2real-cfns3ti-rt-role-")
    first_label, second_label = ctx.unique_name("first-"), ctx.unique_name("second-")

    stack_id = create_stack(ctx, cf, stack, _integration_template(role_name, first_label),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    role_arn = f"arn:{partition}:iam::{ctx.account}:role/{role_name}"
    ref = out["IntegrationRef"]
    prefix = f"arn:{partition}:observabilityadmin:{ctx.region}:{ctx.account}:s3tableintegration/"
    assert ref.startswith(prefix) and len(ref) > len(prefix), f"Ref {ref!r} is not under {prefix!r}"
    assert out["IntegrationArn"] == ref, f"GetAtt Arn {out['IntegrationArn']!r} != Ref {ref!r}"
    assert out["WriterRoleArn"] == role_arn, f"role GetAtt {out['WriterRoleArn']!r} != {role_arn!r}"

    # The Ref is found by an independent account-wide list, never only by a read keyed on it.
    listed = until(lambda: _listed_arns(obs), lambda arns: ref in arns)
    assert listed.count(ref) == 1, f"ListS3TableIntegrations returned {listed!r} for Ref {ref!r}"

    got = until(lambda: obs.get_s3_table_integration(Arn=ref),
                lambda r: r.get("Status") == "ACTIVE")
    view = {k: got.get(k) for k in ("Arn", "RoleArn", "Status", "Encryption")}
    want = {"Arn": ref, "RoleArn": role_arn, "Status": "ACTIVE",
            "Encryption": {"SseAlgorithm": "AES256"}}
    assert view == want, f"GetS3TableIntegration {view!r}, expected {want!r}"
    # The integration delivers into the account's CloudWatch-managed table bucket.
    bucket_arn = f"arn:{partition}:s3tables:{ctx.region}:{ctx.account}:bucket/aws-cloudwatch"
    assert got.get("DestinationTableBucketArn") == bucket_arn, (
        f"destination {got.get('DestinationTableBucketArn')!r}, expected {bucket_arn!r}"
    )
    first_tags = until(lambda: _tags(obs, ref), lambda t: "sim2real-s3ti-label" in t)
    assert first_tags == {"sim2real": stack, "sim2real-s3ti-label": first_label}, (
        f"integration tags {first_tags!r}"
    )

    # A tag value is updatable in place: the same ARN carries the new value.
    cf.update_stack(StackName=stack_id, TemplateBody=_integration_template(role_name, second_label),
                    Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"tag update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["IntegrationRef"] == ref, "the tag update replaced it"
    second_tags = until(lambda: _tags(obs, ref),
                        lambda t: t.get("sim2real-s3ti-label") == second_label)
    assert second_tags == {"sim2real": stack, "sim2real-s3ti-label": second_label}, (
        f"integration tags after update {second_tags!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: obs.get_s3_table_integration(Arn=ref))
    expect_error(lambda: obs.get_s3_table_integration(Arn=ref),
                 "ResourceNotFoundException", "Integration not found")
    integration_id = ref[len(prefix):]
    expect_error(lambda: obs.delete_s3_table_integration(Arn=ref),
                 "ResourceNotFoundException",
                 f"Integration {integration_id} from requesterAccountId {ctx.account} not found")
    remaining = until(lambda: _listed_arns(obs), lambda arns: ref not in arns)
    assert ref not in remaining, f"deleted integration still listed: {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
