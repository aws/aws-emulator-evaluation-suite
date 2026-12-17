"""deploy-subnet-route-table-association-across-vpcs-rejected-and-rolled-back."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-subnet-route-table-association-across-vpcs-rejected-and-rolled-back"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

_TERMINAL = frozenset(
    {
        "CREATE_COMPLETE",
        "CREATE_FAILED",
        "ROLLBACK_COMPLETE",
        "ROLLBACK_FAILED",
        "DELETE_COMPLETE",
        "DELETE_FAILED",
        "UPDATE_COMPLETE",
        "UPDATE_ROLLBACK_COMPLETE",
        "UPDATE_FAILED",
        "UPDATE_ROLLBACK_FAILED",
        "IMPORT_COMPLETE",
        "IMPORT_ROLLBACK_COMPLETE",
        "IMPORT_ROLLBACK_FAILED",
    }
)
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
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
    if status.endswith("_IN_PROGRESS") and status not in (
        "DELETE_IN_PROGRESS",
        "REVIEW_IN_PROGRESS",
    ):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(
        cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, deadline - time.monotonic()
    )
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [
            i
            for i, e in enumerate(events)
            if e.get("PhysicalResourceId") == stack_id
            and e["ResourceStatus"] == "DELETE_IN_PROGRESS"
        ]
        failed = [
            (e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in events[starts[-1] if starts else 0 :]
            if e["ResourceStatus"] == "DELETE_FAILED"
        ]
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
                "ValidationError",
                f"Stack with id {name} does not exist",
            ):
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


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"])
        for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [
        e.get("ResourceStatusReason")
        for e in events
        if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status
    ]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


# ---- Check-specific: the network the stacks attach to, the templates, then run(). ----

_NET = "10.75.0.0/16"
_SUBNET = "10.75.8.0/24"
_OTHER_NET = "10.76.0.0/16"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


def _template(subnet_id: str, table_id: str) -> str:
    """One SubnetRouteTableAssociation of ``subnet_id`` with ``table_id``."""
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Association": {
                    "Type": "AWS::EC2::SubnetRouteTableAssociation",
                    "Properties": {"SubnetId": subnet_id, "RouteTableId": table_id},
                },
            },
        }
    )


def _explicit_tables(ec2, subnet_id: str) -> dict[str, str]:
    """``{route table id: association id}`` of every explicit association naming the subnet."""
    found = {}
    for table in paginate(
        ec2,
        "describe_route_tables",
        "RouteTables",
        Filters=[{"Name": "association.subnet-id", "Values": [subnet_id]}],
    ):
        for assoc in table["Associations"]:
            if (
                assoc.get("SubnetId") == subnet_id
                and assoc["AssociationState"]["State"] == "associated"
            ):
                found[table["RouteTableId"]] = assoc["RouteTableAssociationId"]
    return found


def _settle(ec2, subnet_id: str, want: dict[str, str], budget_s: float = 60.0) -> None:
    """Poll the subnet's explicit associations until they are exactly ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        found = _explicit_tables(ec2, subnet_id)
        if found == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"subnet's explicit associations read {found!r}, expected {want!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A SubnetRouteTableAssociation joining a subnet to a route table of another VPC fails with
    EC2's refusal and rolls back, while the same resource naming a table in the subnet's VPC deploys.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-subnetroutetableassociation.html
    """
    ec2 = ctx.client("ec2")
    cf = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-xsvc-rtbvpc-")

    vpcs = []
    for block in (_NET, _OTHER_NET):
        vid = ec2.create_vpc(CidrBlock=block, TagSpecifications=_tagged("vpc", name))["Vpc"][
            "VpcId"
        ]
        ctx.on_cleanup(_teardown(lambda v=vid: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
        vpcs.append(vid)
    ec2.get_waiter("vpc_available").wait(VpcIds=vpcs, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    home_vpc, other_vpc = vpcs
    subnet_id = ec2.create_subnet(
        VpcId=home_vpc, CidrBlock=_SUBNET, TagSpecifications=_tagged("subnet", name)
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )
    tables = []
    for vid in vpcs:
        rtb_id = ec2.create_route_table(VpcId=vid, TagSpecifications=_tagged("route-table", name))[
            "RouteTable"
        ]["RouteTableId"]
        ctx.on_cleanup(
            _teardown(
                lambda r=rtb_id: ec2.delete_route_table(RouteTableId=r),
                "InvalidRouteTableID.NotFound",
            )
        )
        tables.append(rtb_id)
    home_table, foreign_table = tables

    bad_id = create_stack(ctx, cf, f"{name}-foreign", _template(subnet_id, foreign_table))
    status = wait_stack(cf, bad_id)
    events = stack_events(cf, bad_id)
    rows = decisive_rows(events, "Association")
    assert (status, rows) == (
        "ROLLBACK_COMPLETE",
        [("Association", "CREATE_FAILED"), ("Association", "DELETE_COMPLETE")],
    ), f"the cross-VPC stack ended {status!r} with association events {rows!r}"
    reason = failed_reason(events, "Association")
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"the failure is not a resource-handler refusal: {reason!r}"
    # EC2's refusal names both ids; they, the request id and the attempt count are masked.
    neutral = (
        m["message"].replace(foreign_table, "<route-table-id>").replace(subnet_id, "<subnet-id>")
    )
    neutral = re.sub(r"Request ID: [^,;)]+", "Request ID: <id>", neutral)
    neutral = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", neutral)
    got = (m["code"], neutral)
    want = (
        "GeneralServiceException",
        "route table <route-table-id> and subnet <subnet-id> belong to different networks "
        "(Service: Ec2, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    )
    assert got == want, f"handler code and EC2 refusal read {got!r}, expected {want!r}"

    # Nothing was associated: neither table lists the subnet and it has no explicit association.
    _settle(ec2, subnet_id, {})
    foreign = ec2.describe_route_tables(RouteTableIds=[foreign_table])["RouteTables"][0][
        "Associations"
    ]
    assert foreign == [], f"the other VPC's table lists associations: {foreign!r}"

    # Twin: the same resource naming the subnet's own VPC table deploys, and EC2 shows it by its id.
    good_id = create_stack(ctx, cf, f"{name}-home", _template(subnet_id, home_table))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"the same-VPC stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    physical = cf.describe_stack_resource(StackName=good_id, LogicalResourceId="Association")[
        "StackResourceDetail"
    ]["PhysicalResourceId"]
    _settle(ec2, subnet_id, {home_table: physical})
    delete_stack(cf, good_id)
    _settle(ec2, subnet_id, {})


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
