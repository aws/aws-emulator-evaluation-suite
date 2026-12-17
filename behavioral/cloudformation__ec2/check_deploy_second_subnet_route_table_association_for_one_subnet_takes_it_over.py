"""deploy-second-subnet-route-table-association-for-one-subnet-takes-it-over."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-second-subnet-route-table-association-for-one-subnet-takes-it-over"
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


# ---- Check-specific: the network the stacks attach to, the templates, then run(). ----

_NET = "10.74.0.0/16"
_SUBNET = "10.74.8.0/24"
# Stands in for a captured id in a refusal message, so the message compares whole.
_ASSOC_ID = "<association-id>"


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


def _template(subnet_id: str, *table_ids: str) -> str:
    """One SubnetRouteTableAssociation per table for the same subnet, each after the one before."""
    resources = {}
    for i, table_id in enumerate(table_ids, start=1):
        res = {
            "Type": "AWS::EC2::SubnetRouteTableAssociation",
            "Properties": {"SubnetId": subnet_id, "RouteTableId": table_id},
        }
        if i > 1:
            res["DependsOn"] = f"Association{i - 1}"
        resources[f"Association{i}"] = res
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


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


def _refusal(fn, ids: dict[str, str]) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises, each captured id in ``ids`` replaced by
    its placeholder so the message compares whole; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        message = exc.response["Error"]["Message"]
        for captured, placeholder in ids.items():
            message = message.replace(captured, placeholder)
        return exc.response["Error"]["Code"], message
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _budget_s(ctx, cap_s: float) -> float:
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx) -> bool:
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _wait_stack_capped(ctx, cf, stack_id, cap_s: float = 300.0):
    """wait_stack within the run budget; a wait the run budget ended raises TimeoutError."""
    try:
        return wait_stack(cf, stack_id, timeout_s=_budget_s(ctx, cap_s))
    except AssertionError as exc:
        if _budget_spent(ctx):
            raise TimeoutError(str(exc)) from None
        raise


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A SubnetRouteTableAssociation for a subnet another one already associated deploys and moves
    the subnet to its table, retiring the first association; deleting the stack frees the subnet.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-subnetroutetableassociation.html
    """
    ec2 = ctx.client("ec2")
    cf = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-xsvc-rtbcfn-")

    vpc_id = ec2.create_vpc(CidrBlock=_NET, TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 30}
    )
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET, TagSpecifications=_tagged("subnet", name)
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )
    tables = []
    for _ in range(2):
        rtb_id = ec2.create_route_table(
            VpcId=vpc_id, TagSpecifications=_tagged("route-table", name)
        )["RouteTable"]["RouteTableId"]
        ctx.on_cleanup(
            _teardown(
                lambda r=rtb_id: ec2.delete_route_table(RouteTableId=r),
                "InvalidRouteTableID.NotFound",
            )
        )
        tables.append(rtb_id)
    table_a, table_b = tables

    stack_id = create_stack(ctx, cf, name, _template(subnet_id, table_a, table_b))
    status = _wait_stack_capped(ctx, cf, stack_id)
    rows = decisive_rows(stack_events(cf, stack_id), "Association1", "Association2")
    assert (status, rows) == (
        "CREATE_COMPLETE",
        [("Association1", "CREATE_COMPLETE"), ("Association2", "CREATE_COMPLETE")],
    ), f"the two-association stack ended {status!r} with association events {rows!r}"
    phys = {
        r["LogicalResourceId"]: r["PhysicalResourceId"]
        for r in paginate(cf, "list_stack_resources", "StackResourceSummaries", StackName=stack_id)
    }
    first, second = phys["Association1"], phys["Association2"]
    assert first.startswith("rtbassoc-") and second.startswith("rtbassoc-") and first != second, (
        f"the association resources' physical ids are {phys!r}, expected two distinct rtbassoc- ids"
    )

    # EC2 shows the subnet on B alone, by the second resource's id; A holds nothing.
    _settle(ec2, subnet_id, {table_b: second})
    a_assocs = ec2.describe_route_tables(RouteTableIds=[table_a])["RouteTables"][0]["Associations"]
    assert a_assocs == [], f"route table A still lists associations: {a_assocs!r}"

    # The first resource's association id is retired: EC2 no longer knows it.
    # The message names the retired association by its id, which the helper replaces with a placeholder.
    got = _refusal(lambda: ec2.disassociate_route_table(AssociationId=first), {first: _ASSOC_ID})
    want = ("InvalidAssociationID.NotFound", f"The association ID '{_ASSOC_ID}' does not exist")
    assert got == want, (
        f"disassociating the retired association answered {got!r}, expected {want!r}"
    )

    # Deleting the stack removes the association it holds, and the subnet falls back to the main table.
    delete_stack(cf, stack_id)
    _settle(ec2, subnet_id, {})
    b_assocs = ec2.describe_route_tables(RouteTableIds=[table_b])["RouteTables"][0]["Associations"]
    assert b_assocs == [], (
        f"route table B still lists associations after the stack delete: {b_assocs!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
