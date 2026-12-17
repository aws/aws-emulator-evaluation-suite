"""deploy-security-group-refused-by-ec2-is-audited-with-its-error-as-cloudformation."""
from __future__ import annotations

import datetime
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-security-group-refused-by-ec2-is-audited-with-its-error-as-cloudformation"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudtrail", "ec2"]

_LOGICAL = "Fenced"
_INVOKER = "cloudformation.amazonaws.com"
_AUDIT_CODE = "Client.InvalidVpcID.NotFound"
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


def _group_template(group_name: str, vpc_id: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {_LOGICAL: {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupName": group_name, "VpcId": vpc_id,
            "GroupDescription": "sim2real group a stack asks EC2 for",
        }}},
    })


def _audited_creates(trail, since: datetime.datetime, wanted: set[str]) -> dict[str, list]:
    """Every CreateSecurityGroup audit record since ``since``, keyed by a group name in ``wanted``."""
    by_name: dict[str, list] = {}
    for page in trail.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventName",
                               "AttributeValue": "CreateSecurityGroup"}],
            StartTime=since):
        for row in page["Events"]:
            record = json.loads(row["CloudTrailEvent"])
            group_name = (record.get("requestParameters") or {}).get("groupName")
            if group_name in wanted:
                by_name.setdefault(group_name, []).append(record)
    return by_name


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """When EC2 refuses the security group a stack asks for, CloudTrail records that refused call
    with EC2's error code and message, no response, and CloudFormation as its invoker and source.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
    """
    ec2 = ctx.client("ec2")
    cf = ctx.client("cloudformation")
    trail = ctx.client("cloudtrail")
    base = ctx.unique_name("sim2real-xsvc-sgr-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    vpc_id = ec2.create_vpc(CidrBlock="10.73.0.0/24", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": base}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{17}", vpc_id), "CreateVpc returned an id of another shape"
    absent_vpc = f"vpc-0{uuid.uuid4().hex[:16]}"  # the long id form, which begins with 0

    # Control: the same template on the check's own VPC deploys, and EC2 holds the group.
    allowed = f"{base}-own"
    ok_id = create_stack(ctx, cf, f"{base}-ok", _group_template(allowed, vpc_id))
    ok_status = wait_stack(cf, ok_id)
    assert ok_status == "CREATE_COMPLETE", f"the stack on the check's own VPC ended {ok_status!r}"
    group_id = cf.describe_stack_resource(StackName=ok_id, LogicalResourceId=_LOGICAL)[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert re.fullmatch(r"sg-[0-9a-f]{17}", group_id), "the stack's group id has another shape"
    held = paginate(ec2, "describe_security_groups", "SecurityGroups",
                    Filters=[{"Name": "group-id", "Values": [group_id]}])
    assert [(g["GroupName"], g["VpcId"]) for g in held] == [(allowed, vpc_id)], (
        f"EC2 holds {len(held)} group(s) of another name or VPC for the stack's group"
    )

    refused = f"{base}-gone"
    bad_id = create_stack(ctx, cf, f"{base}-bad", _group_template(refused, absent_vpc))
    bad_status = wait_stack(cf, bad_id)
    assert bad_status == "ROLLBACK_COMPLETE", f"the stack on an absent VPC ended {bad_status!r}"
    failed = [e["ResourceStatus"] for e in stack_events(cf, bad_id)
              if e["LogicalResourceId"] == _LOGICAL]
    assert "CREATE_FAILED" in failed, f"the refused group's resource events were {failed!r}"

    left = ctx.time_left()
    budget = _TRAIL_WAIT_S if left is None else max(5.0, min(_TRAIL_WAIT_S, left - 120.0))
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        audited = _audited_creates(trail, since, {allowed, refused})
        if set(audited) == {allowed, refused} or time.monotonic() > deadline:
            break
        time.sleep(pause)
        # LookupEvents is limited to two requests a second per account, so wait longer each round.
        pause = min(pause * 2, 20.0)
    assert set(audited) == {allowed, refused}, (
        f"event history held CreateSecurityGroup only for {sorted(audited)!r} after {budget:.0f}s"
    )
    assert len(audited[allowed]) == 1, f"{len(audited[allowed])} records for the allowed group"
    ok_rec = audited[allowed][0]
    assert "errorCode" not in ok_rec, f"the allowed create is audited with {ok_rec['errorCode']!r}"
    assert (ok_rec.get("responseElements") or {}).get("groupId") == group_id, (
        "the allowed create's record names another group"
    )

    no_rec = audited[refused][-1]
    who = (no_rec.get("sourceIPAddress"), no_rec["userIdentity"].get("invokedBy"))
    assert who == (_INVOKER, _INVOKER), f"the refused call's source and invoker were {who!r}"
    assert who == (ok_rec.get("sourceIPAddress"), ok_rec["userIdentity"].get("invokedBy")), (
        "the allowed and refused calls carry different sources or invokers"
    )
    assert no_rec["requestParameters"].get("vpcId") == absent_vpc, (
        "the refused call's record names another VPC"
    )
    assert no_rec.get("errorCode") == _AUDIT_CODE, (
        f"the refused call's errorCode was {no_rec.get('errorCode')!r}, expected {_AUDIT_CODE!r}"
    )
    want_message = f"The vpc ID '{absent_vpc}' does not exist"
    assert no_rec.get("errorMessage") == want_message, (
        f"the refused call's errorMessage was {no_rec.get('errorMessage')!r}, "
        f"expected {want_message!r}"
    )
    assert no_rec.get("responseElements") is None, "the refused call's record carries a response"

    delete_stack(cf, ok_id)
    gone = paginate(ec2, "describe_security_groups", "SecurityGroups",
                    Filters=[{"Name": "group-id", "Values": [group_id]}])
    assert gone == [], f"the deleted stack's group still lists: {len(gone)} row(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
