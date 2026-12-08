"""deploy-cfn-rds-zero-etl-integration-reads-back-then-child-and-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-rds-zero-etl-integration-reads-back-then-child-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "rds"]

# ---- CloudFormation helpers. ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 1800.0  # per-stack delete deadline, seconds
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


def _refused_as(fn, code, message, *run_values):
    """Assert ``fn()`` raises ``code`` exactly, and ``message`` once each run value reads ``<run>``.

    The run's identifiers differ every run, so only the stable wording around them is graded.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for value in sorted(run_values, key=len, reverse=True):
            text = text.replace(value, "<run>")
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_SETTLED = frozenset({"active", "failed", "needs_attention"})
_DATA_FILTER = "include: *.*"


def _source(cluster_id, subnet_ids):
    """An Aurora MySQL cluster with the binlog settings a zero-ETL source needs, and its writer."""
    return {
        "Subnets": {"Type": "AWS::RDS::DBSubnetGroup", "Properties": {
            "DBSubnetGroupDescription": "sim2real zero-ETL source subnets",
            "SubnetIds": subnet_ids,
        }},
        "BinlogParams": {"Type": "AWS::RDS::DBClusterParameterGroup", "Properties": {
            "Description": "sim2real zero-ETL source binlog settings",
            "Family": "aurora-mysql8.0",
            "Parameters": {
                "aurora_enhanced_binlog": "1",
                "binlog_backup": "0",
                "binlog_format": "ROW",
                "binlog_replication_globaldb": "0",
                "binlog_row_image": "full",
                "binlog_row_metadata": "full",
            },
        }},
        "Source": {"Type": "AWS::RDS::DBCluster", "DeletionPolicy": "Delete", "Properties": {
            "DBClusterIdentifier": cluster_id,
            "Engine": "aurora-mysql",
            "DBClusterParameterGroupName": {"Ref": "BinlogParams"},
            "DBSubnetGroupName": {"Ref": "Subnets"},
            "MasterUsername": "zetlowner",
            "ManageMasterUserPassword": True,
            "BackupRetentionPeriod": 1,
            "DeletionProtection": False,
        }},
        "Writer": {"Type": "AWS::RDS::DBInstance", "DeletionPolicy": "Delete", "Properties": {
            "DBClusterIdentifier": {"Ref": "Source"},
            "DBInstanceClass": "db.t4g.medium",
            "Engine": "aurora-mysql",
            "PubliclyAccessible": False,
        }},
    }


def _target(namespace, workgroup, cluster_id, subnet_ids):
    """A Redshift Serverless namespace that authorizes the source, and a case-sensitive workgroup."""
    source_arn = {"Fn::Sub": "arn:${AWS::Partition}:rds:${AWS::Region}:${AWS::AccountId}:cluster:"
                             + cluster_id}
    return {
        "Warehouse": {"Type": "AWS::RedshiftServerless::Namespace", "Properties": {
            "NamespaceName": namespace,
            "NamespaceResourcePolicy": {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Principal": {"Service": "redshift.amazonaws.com"},
                     "Action": "redshift:AuthorizeInboundIntegration",
                     "Condition": {"StringEquals": {"aws:SourceArn": source_arn}}},
                    {"Effect": "Allow",
                     "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                     "Action": "redshift:CreateInboundIntegration"},
                ],
            },
        }},
        "Compute": {"Type": "AWS::RedshiftServerless::Workgroup", "DependsOn": "Warehouse",
                    "Properties": {
            "WorkgroupName": workgroup,
            "NamespaceName": namespace,
            "BaseCapacity": 8,
            "PubliclyAccessible": False,
            "SubnetIds": subnet_ids,
            "ConfigParameters": [{"ParameterKey": "enable_case_sensitive_identifier",
                                  "ParameterValue": "true"}],
        }},
    }


def _template(names, subnet_ids, with_integration=True):
    resources = {**_source(names["cluster"], subnet_ids),
                 **_target(names["namespace"], names["workgroup"], names["cluster"], subnet_ids)}
    outputs = {"NamespaceArn": {"Value": {"Fn::GetAtt": ["Warehouse", "Namespace.NamespaceArn"]}}}
    if with_integration:
        resources["Replication"] = {
            "Type": "AWS::RDS::Integration", "DependsOn": ["Writer", "Compute"],
            "Properties": {
                "IntegrationName": names["integration"],
                "Description": "sim2real aurora to redshift serverless",
                "DataFilter": _DATA_FILTER,
                "SourceArn": {"Fn::GetAtt": ["Source", "DBClusterArn"]},
                "TargetArn": {"Fn::GetAtt": ["Warehouse", "Namespace.NamespaceArn"]},
                "Tags": [{"Key": "sim2real-integration", "Value": names["integration"]}],
            },
        }
        outputs["IntegrationRef"] = {"Value": {"Ref": "Replication"}}
        outputs["IntegrationArn"] = {"Value": {"Fn::GetAtt": ["Replication", "IntegrationArn"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _settle(fn, done, timeout_s):
    """Read ``fn()`` until ``done(result)``, backing off from 2 s to 30 s; return the result.

    Provisioning here takes many minutes, so the reads thin out instead of polling every 2 s.
    """
    deadline = time.monotonic() + timeout_s
    delay = 2.0
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 30.0)


def _stack_status(cf, stack_id):
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _own_integrations(rds, arn):
    """Every integration DescribeIntegrations lists, across pages, whose ARN is ``arn``."""
    return [i for i in paginate(rds, "describe_integrations", "Integrations")
            if i["IntegrationArn"] == arn]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CloudFormation AWS::RDS::Integration from Aurora MySQL to Redshift Serverless reads back via RDS.

    The integration goes active with the template's name, description, filter, source, target and
    tags; dropping it from the stack makes RDS forget it, and deleting the stack removes the source.
    """
    cf = ctx.client("cloudformation")
    rds = ctx.client("rds")
    subnet_ids = ctx.network().subnet_ids
    assert len(subnet_ids) >= 3, f"a serverless workgroup needs 3 subnets, the network has {subnet_ids!r}"
    stack = ctx.unique_name("sim2real-cfnzetl-")
    names = {
        "cluster": ctx.unique_name("sim2real-zetl-src-"),
        "namespace": ctx.unique_name("sim2real-zetl-ns-"),
        "workgroup": ctx.unique_name("sim2real-zetl-wg-"),
        "integration": ctx.unique_name("sim2real-zetl-itg-"),
    }

    stack_id = create_stack(ctx, cf, stack, _template(names, subnet_ids))
    _settle(lambda: _stack_status(cf, stack_id), lambda s: s in _TERMINAL, 2700.0)
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    ref = out["IntegrationRef"]
    assert re.fullmatch(
        rf"arn:{partition}:rds:{ctx.region}:{ctx.account}:integration:"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", ref
    ), f"Ref is not an RDS integration ARN: {ref!r}"
    assert out["IntegrationArn"] == ref, f"GetAtt IntegrationArn {out['IntegrationArn']!r} != Ref {ref!r}"
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Replication"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == ref, f"PhysicalResourceId {physical!r} != Ref {ref!r}"
    cluster_arn = rds.describe_db_clusters(
        DBClusterIdentifier=names["cluster"])["DBClusters"][0]["DBClusterArn"]

    # The Ref against an unfiltered, paginated DescribeIntegrations, polled to a settled status.
    listed = _settle(lambda: _own_integrations(rds, ref),
                     lambda r: len(r) == 1 and r[0]["Status"] in _SETTLED, 1200.0)
    item = listed[0]
    got = {k: item.get(k) for k in ("IntegrationName", "Description", "DataFilter", "SourceArn",
                                    "TargetArn", "Status")}
    want = {"IntegrationName": names["integration"],
            "Description": "sim2real aurora to redshift serverless",
            "DataFilter": _DATA_FILTER, "SourceArn": cluster_arn,
            "TargetArn": out["NamespaceArn"], "Status": "active"}
    assert got == want, f"DescribeIntegrations reads {got!r}, expected {want!r}"
    assert out["NamespaceArn"].startswith(
        f"arn:{partition}:redshift-serverless:{ctx.region}:{ctx.account}:namespace/"
    ), f"target is not a serverless namespace ARN: {out['NamespaceArn']!r}"
    own_tags = {t["Key"]: t["Value"] for t in item.get("Tags", [])
                if not t["Key"].startswith("aws:")}
    assert own_tags == {"sim2real": stack, "sim2real-integration": names["integration"]}, (
        f"integration tags {own_tags!r}"
    )

    # Child before parent: an update dropping only the integration deletes it in RDS, while the
    # source cluster still answers.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(names, subnet_ids, with_integration=False))
    _settle(lambda: _stack_status(cf, stack_id), lambda s: s in _TERMINAL, 1500.0)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"integration-dropping update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    remaining = _settle(lambda: _own_integrations(rds, ref), lambda r: r == [], 600.0)
    assert remaining == [], f"the dropped integration is still listed: {remaining!r}"
    _refused_as(
        lambda: rds.delete_integration(IntegrationIdentifier=ref),
        "IntegrationNotFoundFault",
        "Integration with identifier <run> could not be found. The integration might have been "
        "deleted, or you provided an incorrect identifier. Check the integration identifier and "
        "try again.",
        ref,
    )
    parent = rds.describe_db_clusters(DBClusterIdentifier=names["cluster"])["DBClusters"]
    assert [c["DBClusterArn"] for c in parent] == [cluster_arn], f"source cluster reads {parent!r}"

    cf.delete_stack(StackName=stack_id)
    _settle(lambda: _stack_status(cf, stack_id), lambda s: not s.endswith("_IN_PROGRESS"), 1800.0)
    delete_stack(cf, stack_id)
    until_raises(lambda: rds.describe_db_clusters(DBClusterIdentifier=names["cluster"]),
                 timeout_s=300.0)
    _refused_as(lambda: rds.describe_db_clusters(DBClusterIdentifier=names["cluster"]),
                "DBClusterNotFoundFault", "DBCluster <run> not found.", names["cluster"])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
