"""deploy-ec2-gateway-route-table-association-on-table-with-a-route-outside-the-vpc-rejected."""
from __future__ import annotations

import json
import re
import time


from behavioral_harness import tags

CHECK = "deploy-ec2-gateway-route-table-association-on-table-with-a-route-outside-the-vpc-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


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


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


# ---- Check-specific: the template, then run(). ----

_VPC_CIDR = "10.75.0.0/16"
_ID_SHAPES = {
    "vpc": re.compile(r"vpc-[0-9a-f]{8}(?:[0-9a-f]{9})?"),
    "igw": re.compile(r"igw-[0-9a-f]{8}(?:[0-9a-f]{9})?"),
    "rtb": re.compile(r"rtb-[0-9a-f]{8}(?:[0-9a-f]{9})?"),
}


def shaped(kind, value):
    """``value`` once it matches the ``kind`` id shape in ``_ID_SHAPES``; anything else fails."""
    assert isinstance(value, str) and _ID_SHAPES[kind].fullmatch(value), (
        f"{kind} id has an unexpected shape: {value!r}"
    )
    return value


_REJECTED = (
    "Route table contains unsupported route destination. The unsupported route destination is "
    "less specific than or non-overlapping with VPC local CIDR. "
    "(Service: Ec2, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "GeneralServiceException",
)


def _template(edge_table=None):
    """A VPC with an attached internet gateway, a "Routed" table whose default route targets the
    gateway and a "Plain" table with only the local route; ``edge_table`` names the edge's table."""
    resources = {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": _VPC_CIDR}},
        "Igw": {"Type": "AWS::EC2::InternetGateway"},
        "Attach": {"Type": "AWS::EC2::VPCGatewayAttachment", "Properties": {
            "VpcId": {"Ref": "Net"}, "InternetGatewayId": {"Ref": "Igw"}}},
        "Routed": {"Type": "AWS::EC2::RouteTable", "Properties": {"VpcId": {"Ref": "Net"}}},
        "Plain": {"Type": "AWS::EC2::RouteTable", "Properties": {"VpcId": {"Ref": "Net"}}},
        "Egress": {"Type": "AWS::EC2::Route", "DependsOn": "Attach", "Properties": {
            "RouteTableId": {"Ref": "Routed"}, "DestinationCidrBlock": "0.0.0.0/0",
            "GatewayId": {"Ref": "Igw"}}},
    }
    if edge_table is not None:
        resources["Edge"] = {
            "Type": "AWS::EC2::GatewayRouteTableAssociation",
            "DependsOn": ["Attach", "Egress"],
            "Properties": {"GatewayId": {"Ref": "Igw"}, "RouteTableId": {"Ref": edge_table}},
        }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": {"VpcId": {"Value": {"Ref": "Net"}},
                                   "IgwId": {"Value": {"Ref": "Igw"}},
                                   "RoutedId": {"Value": {"Ref": "Routed"}},
                                   "PlainId": {"Value": {"Ref": "Plain"}}}})


def _gateway_associations(ec2, vpc_id, igw_id):
    """(route table id, state) of every association naming the gateway in the VPC's tables."""
    tables = paginate(ec2, "describe_route_tables", "RouteTables",
                      Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])
    return sorted((a["RouteTableId"], a["AssociationState"]["State"])
                  for t in tables for a in t.get("Associations", [])
                  if a.get("GatewayId") == igw_id)


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """EC2 refuses a CloudFormation gateway association on a table with a route outside the VPC.

    The update rolls back with no edge on the gateway, and the same association declared on the
    VPC's local-only table then deploys and reads back as associated.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/gateway-route-tables.html
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-cfngrtaneg-")

    stack_id = create_stack(ctx, cf, stack, _template())
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    vpc_id, igw_id = shaped("vpc", out["VpcId"]), shaped("igw", out["IgwId"])
    routed, plain = shaped("rtb", out["RoutedId"]), shaped("rtb", out["PlainId"])
    assert routed != plain, "the two route tables share one id"
    routes = ec2.describe_route_tables(RouteTableIds=[routed])["RouteTables"][0]["Routes"]
    to_gateway = [(r.get("DestinationCidrBlock"), r.get("State")) for r in routes
                  if r.get("GatewayId") == igw_id]
    assert to_gateway == [("0.0.0.0/0", "active")], f"routed table's gateway routes {routes!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template("Routed"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"refused edge update ended {status!r}"
    rows = validation_rows(cf, stack_id)
    assert rows == [], f"refused by early validation, not by EC2: {rows!r}"
    reason = failed_reason(stack_events(cf, stack_id), "Edge")
    got = handler_reason(reason, ctx.account, stack, igw_id, routed)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"
    edges = [e for e in _gateway_associations(ec2, vpc_id, igw_id) if e[1] != "disassociated"]
    assert edges == [], f"the refused edge left an association on the gateway: {edges!r}"

    # The identical association on the VPC's local-only table is accepted.
    cf.update_stack(StackName=stack_id, TemplateBody=_template("Plain"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"edge update on the local-only table ended {status!r}"
    edges = until(lambda: _gateway_associations(ec2, vpc_id, igw_id),
                  lambda got: (plain, "associated") in got)
    live = [e for e in edges if e[1] != "disassociated"]
    assert live == [(plain, "associated")], f"gateway associations after the control {edges!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
