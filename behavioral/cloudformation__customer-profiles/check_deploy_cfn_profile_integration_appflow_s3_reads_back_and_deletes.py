"""deploy-cfn-profile-integration-appflow-s3-reads-back-and-deletes."""
from __future__ import annotations

import json
import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-profile-integration-appflow-s3-reads-back-and-deletes"
GROUP = "deploy"
SERVICES = ["cloudformation", "customer-profiles"]


# CloudFormation helpers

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

def _template(domain, object_type, bucket, flow, tag_value, with_integration=True):
    resources = {
        "Domain": {"Type": "AWS::CustomerProfiles::Domain", "Properties": {
            "DomainName": domain, "DefaultExpirationDays": 30}},
        "Members": {"Type": "AWS::CustomerProfiles::ObjectType", "Properties": {
            "DomainName": {"Ref": "Domain"},
            "ObjectTypeName": object_type,
            "Description": "members pulled from a bucket",
            "AllowProfileCreation": True,
            "Fields": [{"Name": "member", "ObjectTypeField": {
                "Source": "_source.memberId", "Target": "_profile.AccountNumber",
                "ContentType": "STRING"}}],
            "Keys": [{"Name": "member_key", "ObjectTypeKeyList": [
                {"FieldNames": ["member"], "StandardIdentifiers": ["PROFILE", "UNIQUE"]}]}],
        }},
        "FlowKey": {"Type": "AWS::KMS::Key", "Properties": {
            "Description": "sim2real flow key", "PendingWindowInDays": 7,
            "KeyPolicy": {"Version": "2012-10-17", "Statement": [{
                "Sid": "AccountAdmin", "Effect": "Allow",
                "Principal": {"AWS": {
                    "Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                "Action": "kms:*", "Resource": "*"}, {
                "Sid": "FlowUse", "Effect": "Allow",
                "Principal": {"Service": ["appflow.amazonaws.com", "profile.amazonaws.com"]},
                "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:CreateGrant"],
                "Resource": "*"}]},
        }},
        "Source": {"Type": "AWS::S3::Bucket", "Properties": {
            "BucketName": bucket,
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True, "BlockPublicPolicy": True,
                "IgnorePublicAcls": True, "RestrictPublicBuckets": True},
        }},
        "SourcePolicy": {"Type": "AWS::S3::BucketPolicy", "Properties": {
            "Bucket": {"Ref": "Source"},
            "PolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Sid": "FlowReads", "Effect": "Allow",
                "Principal": {"Service": "appflow.amazonaws.com"},
                "Action": ["s3:ListBucket", "s3:GetObject"],
                "Resource": [{"Fn::GetAtt": ["Source", "Arn"]},
                             {"Fn::Sub": "${Source.Arn}/*"}],
                "Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}},
            }]},
        }},
    }
    outputs = {"DomainRef": {"Value": {"Ref": "Domain"}}}
    if with_integration:
        resources["Pull"] = {
            "Type": "AWS::CustomerProfiles::Integration",
            "DependsOn": ["SourcePolicy"],
            "Properties": {
                "DomainName": {"Ref": "Domain"},
                "ObjectTypeName": object_type,
                "FlowDefinition": {
                    "FlowName": flow,
                    "Description": "members from the source bucket",
                    "KmsArn": {"Fn::GetAtt": ["FlowKey", "Arn"]},
                    "SourceFlowConfig": {
                        "ConnectorType": "S3",
                        "SourceConnectorProperties": {"S3": {
                            "BucketName": {"Ref": "Source"}, "BucketPrefix": "members"}},
                    },
                    "Tasks": [
                        {"TaskType": "Filter", "SourceFields": ["memberId"],
                         "ConnectorOperator": {"S3": "PROJECTION"}},
                        {"TaskType": "Map", "SourceFields": ["memberId"],
                         "DestinationField": "memberId", "ConnectorOperator": {"S3": "NO_OP"}},
                    ],
                    "TriggerConfig": {"TriggerType": "OnDemand"},
                },
                "Tags": [{"Key": "sim2real-integration", "Value": tag_value}],
            },
        }
        resources["Pull"]["DependsOn"].append("Members")
        outputs["PullRef"] = {"Value": {"Ref": "Pull"}}
        outputs["PullCreatedAt"] = {"Value": {"Fn::GetAtt": ["Pull", "CreatedAt"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _listed_uris(profiles, domain):
    uris, token = [], None
    while True:
        kw = {"DomainName": domain, "MaxResults": 100}
        if token:
            kw["NextToken"] = token
        page = profiles.list_integrations(**kw)
        uris += [item["Uri"] for item in page.get("Items", [])]
        token = page.get("NextToken")
        if not token:
            return uris


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Customer Profiles integration reads back under the ARN of the flow it names.

    Its object type and tags match; a tag update keeps it in place, dropping it removes the
    integration while the domain answers, and deleting the stack removes the domain.
    """
    cf = ctx.client("cloudformation")
    profiles = ctx.client("customer-profiles")
    stack = ctx.unique_name("sim2real-cfncp-in-")
    domain = ctx.unique_name("sim2real-cfncp-in-d-")
    bucket = ctx.unique_name("sim2real-cfncp-in-b-")
    flow = ctx.unique_name("sim2real-cfncp-in-f-")
    object_type = ctx.unique_name("sim2real_members_").replace("-", "_")

    stack_id = create_stack(ctx, cf, stack, _template(domain, object_type, bucket, flow, "first"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    uri = f"arn:{partition}:appflow:{ctx.region}:{ctx.account}:flow/{flow}"
    listed = until(lambda: _listed_uris(profiles, domain), lambda uris: uri in uris)
    assert listed == [uri], f"ListIntegrations in the domain: {listed!r}"
    assert out["PullRef"] == f"{domain}|{uri}", f"Integration Ref {out['PullRef']!r}"

    got = profiles.get_integration(DomainName=domain, Uri=uri)
    seen = {k: got.get(k) for k in ("DomainName", "Uri", "ObjectTypeName")}
    assert seen == {"DomainName": domain, "Uri": uri, "ObjectTypeName": object_type}, (
        f"GetIntegration read {seen!r}"
    )
    tag_map = {k: v for k, v in got.get("Tags", {}).items() if not k.startswith("aws:")}
    assert tag_map == {"sim2real": stack, "sim2real-integration": "first"}, (
        f"integration tags {got.get('Tags')!r}"
    )
    created = datetime.fromisoformat(out["PullCreatedAt"].replace("Z", "+00:00"))
    assert created == got["CreatedAt"], (
        f"GetAtt CreatedAt {out['PullCreatedAt']!r}, service CreatedAt {got['CreatedAt']!r}"
    )

    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(domain, object_type, bucket, flow, "second"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"tag update ended {status!r}"
    after = until(lambda: profiles.get_integration(DomainName=domain, Uri=uri),
                  lambda item: item.get("Tags", {}).get("sim2real-integration") == "second")
    assert after["CreatedAt"] == got["CreatedAt"], (
        f"tag update replaced the integration: CreatedAt {after['CreatedAt']!r}"
    )

    cf.update_stack(StackName=stack_id, TemplateBody=_template(
        domain, object_type, bucket, flow, "second", with_integration=False))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"integration-removing update ended {status!r}"
    until(lambda: _listed_uris(profiles, domain), lambda uris: uri not in uris)
    child_gone = (
        "ResourceNotFoundException",
        f"Integration URI ({uri}) not found for DomainName ({domain})",
    )
    expect_error(
        lambda: profiles.get_integration(DomainName=domain, Uri=uri), *child_gone
    )
    assert profiles.get_domain(DomainName=domain)["DomainName"] == domain, "domain gone early"

    delete_stack(cf, stack_id)
    until_raises(lambda: profiles.get_domain(DomainName=domain))
    domain_gone = (
        "ResourceNotFoundException",
        f"Domain {domain} is not found",
    )
    expect_error(
        lambda: profiles.get_domain(DomainName=domain), *domain_gone
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
