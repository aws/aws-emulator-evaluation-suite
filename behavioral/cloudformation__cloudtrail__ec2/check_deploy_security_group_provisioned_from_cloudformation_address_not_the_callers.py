"""deploy-security-group-provisioned-from-cloudformation-address-not-the-callers."""
from __future__ import annotations

import datetime
import ipaddress
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-security-group-provisioned-from-cloudformation-address-not-the-callers"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudtrail", "ec2"]

_LOGICAL = "Stacked"
_TRAIL_WAIT_S = 1200.0  # event history usually shows a management event within 15 minutes

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack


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
    shape = (rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:"
             rf"stack/{re.escape(name)}/[0-9a-f-]+")
    assert re.fullmatch(shape, created["StackId"]), "CreateStack returned another StackId shape"
    return created["StackId"]


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


# ---- check-specific part ----


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code is not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _trail_events(trail, since: datetime.datetime, names: set[str]) -> dict[str, dict]:
    """The CreateSecurityGroup records since ``since`` whose group name is one of ``names``."""
    found: dict[str, dict] = {}
    pages = trail.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "CreateSecurityGroup"}],
        StartTime=since,
    )
    for page in pages:
        for row in page["Events"]:
            record = json.loads(row["CloudTrailEvent"])
            name = (record.get("requestParameters") or {}).get("groupName")
            if name in names:
                found[name] = record
    return found


def _in_runner_egress(ctx, source: str) -> bool:
    """Whether ``source`` is an address inside the runner's own egress ranges."""
    try:
        addr = ipaddress.ip_address(source)
    except ValueError:
        return False
    return any(addr in ipaddress.ip_network(cidr, strict=False) for cidr in ctx.ingress_cidrs())


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's EC2 calls come from CloudFormation's own address, not the CreateStack caller's,
    while carrying the caller's identity; a direct call from the same caller shows its own address.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/control-access-with-iam.html
    """
    ec2 = ctx.client("ec2")
    cf = ctx.client("cloudformation")
    trail = ctx.client("cloudtrail")
    base = ctx.unique_name("sim2real-xsvc-sip-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    vpc_id = ec2.create_vpc(CidrBlock="10.72.0.0/24", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": base}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned id {vpc_id!r}"

    direct = f"{base}-direct"
    direct_id = ec2.create_security_group(
        GroupName=direct, Description="sim2real group created by a direct call", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": base}]}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=direct_id),
                             "InvalidGroup.NotFound"))
    assert direct_id.startswith("sg-"), f"CreateSecurityGroup returned id {direct_id!r}"

    stacked = f"{base}-stacked"
    template = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {_LOGICAL: {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupName": stacked, "VpcId": vpc_id,
            "GroupDescription": "sim2real group created by a stack",
        }}},
    })
    stack_id = create_stack(ctx, cf, f"{base}-stack", template)
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"the security group stack ended {status!r}"
    stacked_id = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId=_LOGICAL)[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert stacked_id.startswith("sg-"), f"the stack's group has physical id {stacked_id!r}"

    left = ctx.time_left()
    budget = _TRAIL_WAIT_S if left is None else max(5.0, min(_TRAIL_WAIT_S, left - 120.0))
    deadline = time.monotonic() + budget
    delay = 2.0
    while True:
        records = _trail_events(trail, since, {direct, stacked})
        if len(records) == 2 or time.monotonic() > deadline:
            break
        time.sleep(delay)
        # Back off: LookupEvents allows two requests a second per account, and each read pages.
        delay = min(delay * 2, 20.0)
    assert set(records) == {direct, stacked}, (
        f"event history showed CreateSecurityGroup for {sorted(records)!r} after {budget:.0f}s"
    )
    mine, theirs = records[direct], records[stacked]
    seen = {k: (r.get("sourceIPAddress"), r.get("userAgent"),
                (r.get("userIdentity") or {}).get("invokedBy"),
                (r.get("userIdentity") or {}).get("type"))
            for k, r in (("direct", mine), ("stack", theirs))}

    assert (mine.get("responseElements") or {}).get("groupId") == direct_id, (
        f"the direct record names another group: {seen!r}"
    )
    assert (theirs.get("responseElements") or {}).get("groupId") == stacked_id, (
        f"the stack's record names another group: {seen!r}"
    )
    assert _in_runner_egress(ctx, mine["sourceIPAddress"]), (
        f"the direct call's source is not the caller's own address: {seen!r}"
    )
    assert not _in_runner_egress(ctx, theirs["sourceIPAddress"]), (
        f"the stack's call came from the caller's address: {seen!r}"
    )
    assert theirs["userIdentity"].get("invokedBy") == "cloudformation.amazonaws.com", (
        f"the stack's call does not name CloudFormation as its invoker: {seen!r}"
    )
    assert theirs["sourceIPAddress"] == theirs["userIdentity"]["invokedBy"], (
        f"the stack's call does not carry CloudFormation as its source: {seen!r}"
    )
    assert "invokedBy" not in mine["userIdentity"], f"the direct call names an invoker: {seen!r}"
    caller = mine["userIdentity"]["arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:(iam|sts)::{ctx.account}:\S+", caller), (
        "the direct call's record carries no principal ARN of this account"
    )
    assert theirs["userIdentity"]["arn"] == caller, (
        "the stack's call does not carry the CreateStack caller's principal"
    )

    delete_stack(cf, stack_id)
    gone = paginate(ec2, "describe_security_groups", "SecurityGroups",
                    Filters=[{"Name": "group-id", "Values": [stacked_id]}])
    assert gone == [], f"the deleted stack's group still lists: {len(gone)} row(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
