"""saved-alias-reads-the-draft-function-while-default-read-keeps-the-published-one."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "saved-alias-reads-the-draft-function-while-default-read-keeps-the-published-one"
GROUP = "flow-versions"
SERVICES = ["connect", "lambda"]

_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_LOOKUP = "def handler(event, context):\n    return {'queue': 'billing'}\n"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _archive():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lookup.py", _LOOKUP)
    return buf.getvalue()


def _unlink_role(iam, name):
    _teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_EXEC_POLICY),
              "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()


def _lookup_function(ctx, lam, role_arn, label):
    name = ctx.unique_name(f"sim2real-xsvc-flow-{label}-")
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="lookup.handler",
                Role=role_arn, Code={"ZipFile": _archive()}, Timeout=5,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created execution role is briefly not assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    return arn


def _close_instance(connect, instance_id, budget_s=50.0):
    """DeleteInstance, then wait until the instance no longer describes."""
    for attempt in range(10):
        try:
            connect.delete_instance(InstanceId=instance_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # A just-activated instance can refuse its delete for a moment.
            if code != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"instance still describable {budget_s}s after DeleteInstance")


def _open_instance(ctx, connect):
    created = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED", InstanceAlias=ctx.unique_name("sim2real-flow-"),
        InboundCallsEnabled=False, OutboundCallsEnabled=False, Tags={"sim2real": CHECK},
    )
    instance_id = created["Id"]
    ctx.on_cleanup(lambda: _close_instance(connect, instance_id))
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + min(300, max(60, left - 150))
    status = None
    while time.monotonic() < deadline:
        status = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if status in ("ACTIVE", "CREATION_FAILED"):
            break
        time.sleep(2)
    assert status == "ACTIVE", f"instance status was {status!r}, expected ACTIVE"
    return instance_id


def _routing_flow(fn_arn):
    """Flow-language content whose one function call is ``fn_arn``."""
    return json.dumps({
        "Version": "2019-10-30", "StartAction": "lookup",
        "Actions": [
            {"Identifier": "lookup", "Type": "InvokeLambdaFunction",
             "Parameters": {"LambdaFunctionARN": fn_arn, "InvocationTimeLimitSeconds": "3"},
             "Transitions": {"NextAction": "hangup",
                             "Errors": [{"NextAction": "hangup", "ErrorType": "NoMatchingError"}]}},
            {"Identifier": "hangup", "Type": "DisconnectParticipant", "Parameters": {},
             "Transitions": {}},
        ],
    })


def _invoked(flow):
    """The function ARNs the flow's content calls."""
    actions = json.loads(flow["Content"])["Actions"]
    return [a["Parameters"]["LambdaFunctionARN"] for a in actions
            if a["Type"] == "InvokeLambdaFunction"]


def _read_until(connect, instance_id, flow_ref, want):
    """Describe ``flow_ref`` until the functions it calls equal ``want``."""
    deadline = time.monotonic() + 60
    flow = connect.describe_contact_flow(InstanceId=instance_id, ContactFlowId=flow_ref)["ContactFlow"]
    while _invoked(flow) != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"{flow_ref!r} still calls {_invoked(flow)!r}, expected {want!r}")
        time.sleep(2)
        flow = connect.describe_contact_flow(
            InstanceId=instance_id, ContactFlowId=flow_ref)["ContactFlow"]
    return flow


def _associated(connect, instance_id):
    pages = connect.get_paginator("list_lambda_functions").paginate(InstanceId=instance_id)
    return {arn for page in pages for arn in page["LambdaFunctions"]}


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A draft saved through a flow's $SAVED alias is what the alias reads, while the default read
    keeps serving the published content and its function until the draft is published.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/sop-routing-ctr-flowlog.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    connect = ctx.client("connect")

    role = ctx.unique_name("sim2real-xsvc-flow-exec-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _unlink_role(iam, role))
    iam.attach_role_policy(RoleName=role, PolicyArn=_EXEC_POLICY)
    live_fn = _lookup_function(ctx, lam, role_arn, "live")
    draft_fn = _lookup_function(ctx, lam, role_arn, "draft")

    instance_id = _open_instance(ctx, connect)
    for fn_arn in (live_fn, draft_fn):
        connect.associate_lambda_function(InstanceId=instance_id, FunctionArn=fn_arn)
        ctx.on_cleanup(_teardown(
            lambda a=fn_arn: connect.disassociate_lambda_function(
                InstanceId=instance_id, FunctionArn=a),
            "ResourceNotFoundException"))
    linked = _associated(connect, instance_id)
    assert {live_fn, draft_fn} <= linked, f"the instance lists {len(linked)} function(s), not both"

    flow_id = connect.create_contact_flow(
        InstanceId=instance_id, Name=ctx.unique_name("sim2real-route-"), Type="CONTACT_FLOW",
        Content=_routing_flow(live_fn), Status="PUBLISHED", Tags={"sim2real": CHECK},
    )["ContactFlowId"]
    _read_until(connect, instance_id, flow_id, [live_fn])

    connect.update_contact_flow_content(InstanceId=instance_id, ContactFlowId=f"{flow_id}:$SAVED",
                                        Content=_routing_flow(draft_fn))
    draft = _read_until(connect, instance_id, f"{flow_id}:$SAVED", [draft_fn])
    published = _read_until(connect, instance_id, flow_id, [live_fn])
    assert draft["Id"] == flow_id == published["Id"], "the alias read a different flow"
    assert (published["Status"], draft["Status"]) == ("PUBLISHED", "PUBLISHED"), (
        f"statuses were default={published['Status']!r} saved={draft['Status']!r}; a flow with "
        "a newer draft stays PUBLISHED")

    connect.update_contact_flow_content(InstanceId=instance_id, ContactFlowId=flow_id,
                                        Content=_routing_flow(draft_fn))
    promoted = _read_until(connect, instance_id, flow_id, [draft_fn])
    assert promoted["Status"] == "PUBLISHED", f"published flow reads as {promoted['Status']!r}"

    # Removed in the body: instance deletion outlasts the teardown budget.
    for fn_arn in (live_fn, draft_fn):
        connect.disassociate_lambda_function(InstanceId=instance_id, FunctionArn=fn_arn)
    _close_instance(connect, instance_id, budget_s=120.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
