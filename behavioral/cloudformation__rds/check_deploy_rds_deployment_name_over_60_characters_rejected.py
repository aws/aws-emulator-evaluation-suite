"""deploy-rds-deployment-name-over-60-characters-rejected."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-rds-deployment-name-over-60-characters-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "rds"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 1500.0  # per stack: a green DB instance and its source each delete in minutes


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


# ---- Check-specific: the source database, the deployment template, run(). ----

_BLUE_CLASS = "db.t4g.micro"


def _two_zones(rds, ec2):
    """Two available zones where RDS MySQL offers the source class."""
    offered = {z["Name"] for o in paginate(
        rds, "describe_orderable_db_instance_options", "OrderableDBInstanceOptions",
        Engine="mysql", DBInstanceClass=_BLUE_CLASS, Vpc=True)
        for z in o.get("AvailabilityZones", [])}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert len(usable) >= 2, f"need two zones offering mysql {_BLUE_CLASS}: {usable!r}"
    return usable[:2]


def _source_template(db_id):
    """A private VPC, a DB subnet group and a MySQL instance with automated backups on."""
    tag = [{"Key": "sim2real-src", "Value": db_id}]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {
            "AdminSecret": {"Type": "String", "NoEcho": True},
            "ZoneA": {"Type": "String"},
            "ZoneB": {"Type": "String"},
        },
        "Resources": {
            "Net": {"Type": "AWS::EC2::VPC", "Properties": {
                "CidrBlock": "10.62.0.0/16", "Tags": tag}},
            "SubA": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Net"}, "CidrBlock": "10.62.1.0/24",
                "AvailabilityZone": {"Ref": "ZoneA"}, "Tags": tag}},
            "SubB": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Net"}, "CidrBlock": "10.62.2.0/24",
                "AvailabilityZone": {"Ref": "ZoneB"}, "Tags": tag}},
            "Group": {"Type": "AWS::RDS::DBSubnetGroup", "Properties": {
                "DBSubnetGroupDescription": "sim2real name-limit source subnets",
                "SubnetIds": [{"Ref": "SubA"}, {"Ref": "SubB"}], "Tags": tag}},
            "Blue": {"Type": "AWS::RDS::DBInstance",
                     "DeletionPolicy": "Delete", "UpdateReplacePolicy": "Delete",
                     "Properties": {
                         "DBInstanceIdentifier": db_id, "Engine": "mysql",
                         "DBInstanceClass": _BLUE_CLASS, "AllocatedStorage": "20",
                         "StorageType": "gp2", "MasterUsername": "srcadmin",
                         "MasterUserPassword": {"Ref": "AdminSecret"},
                         "BackupRetentionPeriod": 1, "DBSubnetGroupName": {"Ref": "Group"},
                         "PubliclyAccessible": False, "MultiAZ": False,
                         "DeletionProtection": False, "DeleteAutomatedBackups": True,
                         "Tags": tag}},
        },
        "Outputs": {"BlueArn": {"Value": {"Fn::GetAtt": ["Blue", "DBInstanceArn"]}}},
    })


def _deployment_template(bg_name, source_arn):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Dep": {"Type": "AWS::RDS::Deployment", "Properties": {
            "BlueGreenDeploymentName": bg_name,
            "Source": source_arn,
            "Tags": [{"Key": "sim2real-bg", "Value": bg_name}],
        }}},
        "Outputs": {"DepTarget": {"Value": {"Fn::GetAtt": ["Dep", "Target"]}}},
    })


def _instance_or_none(rds, db_id):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _drop_green(rds, holder, wait_s):
    """Delete the green instance if the stack delete left it; wait up to ``wait_s`` for it to go."""
    green = holder.get("id")
    if green is None:
        return
    inst = _instance_or_none(rds, green)
    if inst is not None and inst["DBInstanceStatus"] != "deleting":
        try:
            rds.delete_db_instance(DBInstanceIdentifier=green, SkipFinalSnapshot=True,
                                   DeleteAutomatedBackups=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBInstanceNotFound":
                raise
    deadline, pause = time.monotonic() + wait_s, 2.0
    while _instance_or_none(rds, green) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"green instance still present {wait_s:.0f}s into its delete")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _names(token):
    """A 61-character deployment name and its 60-character legal neighbour, same prefix."""
    stem = f"sim2real-bgnl-{token}-"
    long_name = stem + "n" * (61 - len(stem))
    return long_name, long_name[:60]


def _by_name(rds, name):
    return paginate(rds, "describe_blue_green_deployments", "BlueGreenDeployments",
                    Filters=[{"Name": "blue-green-deployment-name", "Values": [name]}])


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS::RDS::Deployment named with 61 characters fails validation and nothing is created.

    The identical template with the 60-character neighbour deploys a blue/green deployment.
    """
    cf = ctx.client("cloudformation")
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    zone_a, zone_b = _two_zones(rds, ec2)
    src_db = ctx.unique_name("sim2real-bgnl-src-")
    long_name, legal_name = _names(secrets.token_hex(4))
    assert (len(long_name), len(legal_name)) == (61, 60), f"names {long_name!r} {legal_name!r}"

    src_id = create_stack(
        ctx, cf, ctx.unique_name("sim2real-bgnl-srcstack-"), _source_template(src_db),
        Parameters=[
            {"ParameterKey": "AdminSecret", "ParameterValue": secrets.token_hex(16)},
            {"ParameterKey": "ZoneA", "ParameterValue": zone_a},
            {"ParameterKey": "ZoneB", "ParameterValue": zone_b},
        ],
    )
    status = wait_stack(cf, src_id, timeout_s=1500.0)
    assert status == "CREATE_COMPLETE", (
        f"source stack ended {status!r}: {decisive_rows(stack_events(cf, src_id))!r}"
    )
    src_arn = stack_outputs(cf, src_id)["BlueArn"]

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-bgnl-bad-"),
                          _deployment_template(long_name, src_arn))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"over-long name stack ended {status!r}"
    want = [("Dep", "PROPERTY_VALIDATION", "FAILED", "FAIL",
             "#/BlueGreenDeploymentName: expected maxLength: 60, actual: 61",
             "/Resources/Dep/Properties/BlueGreenDeploymentName")]
    rows = validation_rows(cf, bad_id)
    assert rows == want, f"validation rows {rows!r}, expected {want!r}"
    reason = [e.get("ResourceStatusReason") for e in stack_events(cf, bad_id)
              if e["LogicalResourceId"] != "Dep" and e["ResourceStatus"] == "CREATE_FAILED"]
    want_reason = ("Validation failed with 1 error(s). Call DescribeEvents to retrieve the full "
                   "list of issues with resource and property details, resolve each error, then "
                   "retry the operation.")
    assert reason == [want_reason], f"stack CREATE_FAILED reason {reason!r}"
    dep_rows = [e["ResourceStatus"] for e in stack_events(cf, bad_id)
                if e["LogicalResourceId"] == "Dep"]
    assert dep_rows == [], f"the refused resource reached a handler: {dep_rows!r}"
    # Absence through RDS, by the refused name and by the 60-character prefix it shares.
    assert not _by_name(rds, long_name), "a deployment carries the refused 61-character name"
    assert not _by_name(rds, legal_name), "a deployment carries the 60-character name early"

    # Legal neighbour: the same template, the one property 60 characters long.
    green = {}
    ctx.on_cleanup(lambda: _drop_green(rds, green, 0.0))
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-bgnl-good-"),
                           _deployment_template(legal_name, src_arn))
    status = wait_stack(cf, good_id, timeout_s=3000.0)
    target = stack_outputs(cf, good_id).get("DepTarget")
    if target:
        green["id"] = target.split(":db:", 1)[1]
    assert status == "CREATE_COMPLETE", (
        f"60-character name stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    listed = until(lambda: _by_name(rds, legal_name),
                   lambda rows: len(rows) == 1 and rows[0]["Status"] == "AVAILABLE",
                   timeout_s=300.0)
    got = (listed[0]["BlueGreenDeploymentName"], listed[0]["Source"], listed[0]["Target"])
    assert got == (legal_name, src_arn, target), (
        f"(name, Source, Target) {got!r}, expected ({legal_name!r}, {src_arn!r}, {target!r})"
    )

    delete_stack(cf, good_id)
    _drop_green(rds, green, 1500.0)
    delete_stack(cf, src_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
