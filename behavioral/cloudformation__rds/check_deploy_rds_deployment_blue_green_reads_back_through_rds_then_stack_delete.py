"""deploy-rds-deployment-blue-green-reads-back-through-rds-then-stack-delete."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-rds-deployment-blue-green-reads-back-through-rds-then-stack-delete"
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


# ---- Check-specific: the source database, the blue/green deployment, run(). ----

_BLUE_CLASS = "db.t4g.micro"
_GREEN_CLASS = "db.t4g.small"


def _two_zones(rds, ec2):
    """Two available zones where RDS MySQL offers both the blue and the green class."""
    offered = None
    for cls in (_BLUE_CLASS, _GREEN_CLASS):
        zones = {z["Name"] for o in paginate(
            rds, "describe_orderable_db_instance_options", "OrderableDBInstanceOptions",
            Engine="mysql", DBInstanceClass=cls, Vpc=True)
            for z in o.get("AvailabilityZones", [])}
        offered = zones if offered is None else offered & zones
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert len(usable) >= 2, f"need two zones offering mysql {_BLUE_CLASS}/{_GREEN_CLASS}: {usable!r}"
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
                "CidrBlock": "10.61.0.0/16", "Tags": tag}},
            "SubA": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Net"}, "CidrBlock": "10.61.1.0/24",
                "AvailabilityZone": {"Ref": "ZoneA"}, "Tags": tag}},
            "SubB": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Net"}, "CidrBlock": "10.61.2.0/24",
                "AvailabilityZone": {"Ref": "ZoneB"}, "Tags": tag}},
            "Group": {"Type": "AWS::RDS::DBSubnetGroup", "Properties": {
                "DBSubnetGroupDescription": "sim2real blue database subnets",
                "SubnetIds": [{"Ref": "SubA"}, {"Ref": "SubB"}], "Tags": tag}},
            "Blue": {"Type": "AWS::RDS::DBInstance",
                     "DeletionPolicy": "Delete", "UpdateReplacePolicy": "Delete",
                     "Properties": {
                         "DBInstanceIdentifier": db_id, "Engine": "mysql",
                         "DBInstanceClass": _BLUE_CLASS, "AllocatedStorage": "20",
                         "StorageType": "gp2", "MasterUsername": "blueadmin",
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
            "TargetDBInstanceClass": _GREEN_CLASS,
            "Tags": [{"Key": "sim2real-bg", "Value": bg_name}],
        }}},
        "Outputs": {
            "DepRef": {"Value": {"Ref": "Dep"}},
            "DepArn": {"Value": {"Fn::GetAtt": ["Dep", "Arn"]}},
            "DepId": {"Value": {"Fn::GetAtt": ["Dep", "BlueGreenDeploymentIdentifier"]}},
            "DepTarget": {"Value": {"Fn::GetAtt": ["Dep", "Target"]}},
            "DepStatus": {"Value": {"Fn::GetAtt": ["Dep", "Status"]}},
        },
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


def _tag_map(rows):
    return {t["Key"]: t["Value"] for t in rows}


def _expect_deployment_gone(fn):
    """``fn()`` is refused BlueGreenDeploymentNotFoundFault, its message framing the id it names.

    The id between the fixed prefix and suffix is server-minted, so only the frame is exact.
    """
    try:
        result = fn()
    except ClientError as exc:
        code = exc.response["Error"].get("Code")
        message = exc.response["Error"].get("Message") or ""
        assert code == "BlueGreenDeploymentNotFoundFault", f"code {code!r}, message {message!r}"
        assert (message.startswith("Blue Green Deployment '")
                and message.endswith("' doesn't exist.")), f"message {message!r}"
        return
    raise AssertionError(f"expected BlueGreenDeploymentNotFoundFault, call succeeded: {result!r}")


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's AWS::RDS::Deployment is a live RDS blue/green deployment matching the template.

    RDS lists it by name with the template's source, green class, tags, Ref and GetAtt values, and
    after the stack is deleted RDS reports the deployment absent.
    """
    cf = ctx.client("cloudformation")
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    zone_a, zone_b = _two_zones(rds, ec2)
    blue_id = ctx.unique_name("sim2real-bgrb-blue-")
    bg_name = ctx.unique_name("sim2real-bgrb-dep-")

    src_id = create_stack(
        ctx, cf, ctx.unique_name("sim2real-bgrb-src-"), _source_template(blue_id),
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
    blue_arn = stack_outputs(cf, src_id)["BlueArn"]
    blue = rds.describe_db_instances(DBInstanceIdentifier=blue_id)["DBInstances"][0]
    assert blue["DBInstanceArn"] == blue_arn, f"blue ARN {blue['DBInstanceArn']!r} != {blue_arn!r}"

    # Registered before the deployment stack, so it runs after that stack's delete.
    green = {}
    ctx.on_cleanup(lambda: _drop_green(rds, green, 0.0))
    dep_stack = ctx.unique_name("sim2real-bgrb-depstack-")
    dep_id = create_stack(ctx, cf, dep_stack, _deployment_template(bg_name, blue_arn))
    status = wait_stack(cf, dep_id, timeout_s=3000.0)
    out = stack_outputs(cf, dep_id)
    if out.get("DepTarget"):
        green["id"] = out["DepTarget"].split(":db:", 1)[1]
    assert status == "CREATE_COMPLETE", (
        f"deployment stack ended {status!r}: {decisive_rows(stack_events(cf, dep_id))!r}"
    )

    # Ref against an independent describe filtered by the template's name, not a read by the Ref.
    listed = until(lambda: paginate(
        rds, "describe_blue_green_deployments", "BlueGreenDeployments",
        Filters=[{"Name": "blue-green-deployment-name", "Values": [bg_name]}]),
        lambda rows: len(rows) == 1 and rows[0]["Status"] == "AVAILABLE", timeout_s=300.0)
    bg = listed[0]
    bg_id = bg["BlueGreenDeploymentIdentifier"]
    assert re.fullmatch(r"bgd-[0-9a-z]+", bg_id), f"deployment id shape {len(bg_id)} chars"
    partition = dep_id.split(":")[1]
    want_arn = f"arn:{partition}:rds:{ctx.region}:{ctx.account}:deployment:{bg_id}"
    arn_shape = (rf"arn:aws[a-z-]*:rds:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
                 r":deployment:bgd-[0-9a-z]+")
    assert re.fullmatch(arn_shape, out["DepArn"]), "GetAtt Arn is not a deployment: ARN"
    got = (out["DepRef"], out["DepArn"], out["DepId"])
    assert got == (want_arn, want_arn, bg_id), (
        f"(Ref, GetAtt Arn, GetAtt BlueGreenDeploymentIdentifier) {got!r}, "
        f"expected ({want_arn!r}, {want_arn!r}, {bg_id!r})"
    )
    got = (bg["BlueGreenDeploymentName"], bg["Source"], bg["Target"], out["DepStatus"])
    assert got == (bg_name, blue_arn, out["DepTarget"], "AVAILABLE"), (
        f"(name, Source, Target, GetAtt Status) {got!r}, expected "
        f"({bg_name!r}, {blue_arn!r}, {out['DepTarget']!r}, 'AVAILABLE')"
    )
    pairs = [(d.get("SourceMember"), d.get("TargetMember")) for d in bg["SwitchoverDetails"]]
    assert pairs == [(blue_arn, bg["Target"])], f"switchover members {pairs!r}"

    # Tags: the template's and the propagated stack tag, on the deployment and through its ARN.
    want_tags = {"sim2real": dep_stack, "sim2real-bg": bg_name}
    assert _tag_map(bg["TagList"]) == want_tags, f"TagList {bg['TagList']!r}"
    arn_tags = _tag_map(rds.list_tags_for_resource(ResourceName=want_arn)["TagList"])
    assert arn_tags == want_tags, f"tags by ARN {arn_tags!r}, expected {want_tags!r}"

    # The write-only TargetDBInstanceClass lands on the green instance; the blue one keeps its own.
    green_db = rds.describe_db_instances(DBInstanceIdentifier=green["id"])["DBInstances"][0]
    blue_db = rds.describe_db_instances(DBInstanceIdentifier=blue_id)["DBInstances"][0]
    got = (green_db["DBInstanceArn"], green_db["DBInstanceClass"], green_db["Engine"],
           blue_db["DBInstanceClass"])
    assert got == (bg["Target"], _GREEN_CLASS, "mysql", _BLUE_CLASS), (
        f"(green ARN, green class, green engine, blue class) {got!r}, expected "
        f"({bg['Target']!r}, {_GREEN_CLASS!r}, 'mysql', {_BLUE_CLASS!r})"
    )

    delete_stack(cf, dep_id)
    until_raises(lambda: rds.describe_blue_green_deployments(BlueGreenDeploymentIdentifier=bg_id),
                 timeout_s=600.0)
    _expect_deployment_gone(
        lambda: rds.describe_blue_green_deployments(BlueGreenDeploymentIdentifier=bg_id))
    by_name = paginate(rds, "describe_blue_green_deployments", "BlueGreenDeployments",
                       Filters=[{"Name": "blue-green-deployment-name", "Values": [bg_name]}])
    assert not by_name, f"the deleted deployment still lists by name: {by_name!r}"
    _expect_deployment_gone(
        lambda: rds.delete_blue_green_deployment(BlueGreenDeploymentIdentifier=bg_id))
    still_blue = rds.describe_db_instances(DBInstanceIdentifier=blue_id)["DBInstances"][0]
    assert still_blue["DBInstanceArn"] == blue_arn, f"blue instance reads {still_blue!r}"

    _drop_green(rds, green, 1500.0)
    delete_stack(cf, src_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
