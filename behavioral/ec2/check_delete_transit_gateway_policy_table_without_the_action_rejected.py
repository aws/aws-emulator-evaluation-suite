"""delete-transit-gateway-policy-table-without-the-action-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-transit-gateway-policy-table-without-the-action-rejected"
GROUP = "transit-gateway"
SERVICES = ["ec2"]

_ACTION = "ec2:DeleteTransitGatewayPolicyTable"
_DETAILS = re.compile(
    r"Go to (?P<page>\S+) for complete details, or call the GetRequestAuthorizationDetails API "
    r"with the following authorization id: (?P<auth_id>[a-z0-9]+)\. "
    r"Encoded authorization failure message: (?P<encoded>[A-Za-z0-9_-]+)"
)


def _tagging(kind, label):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label},
                                            {"Key": "Name", "Value": label}]}]


def _budget(ctx, cap):
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    return max(30.0, min(cap, left - 240.0))


def _wait_for(read, done, what, budget_s):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _gateway_state(ec2, tgw_id):
    found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    return found[0]["State"] if found else "deleted"


def _table_state(ec2, table_id):
    try:
        found = ec2.describe_transit_gateway_policy_tables(
            TransitGatewayPolicyTableIds=[table_id])["TransitGatewayPolicyTables"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "InvalidTransitGatewayPolicyTableId.NotFound":
            return "deleted"
        raise
    return found[0]["State"] if found else "deleted"


def _drop_gateway(ec2, tgw_id):
    def undo() -> None:
        try:
            ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
        except ClientError as err:
            if err.response["Error"]["Code"] != "InvalidTransitGatewayID.NotFound":
                raise
        _wait_for(lambda: _gateway_state(ec2, tgw_id), lambda s: s == "deleted",
                  "the transit gateway's delete", 600.0)

    return undo


def _drop_table(ec2, table_id):
    def undo() -> None:
        if _table_state(ec2, table_id) not in ("deleting", "deleted"):
            try:
                ec2.delete_transit_gateway_policy_table(TransitGatewayPolicyTableId=table_id)
            except ClientError as err:
                if err.response["Error"]["Code"] != "InvalidTransitGatewayPolicyTableId.NotFound":
                    raise
        _wait_for(lambda: _table_state(ec2, table_id), lambda s: s == "deleted",
                  "the policy table's delete", 300.0)

    return undo


def _drop_role(iam, role, policy):
    def undo() -> None:
        try:
            iam.delete_role_policy(RoleName=role, PolicyName=policy)
        except ClientError as err:
            if err.response["Error"]["Code"] != "NoSuchEntity":
                raise
        try:
            iam.delete_role(RoleName=role)
        except ClientError as err:
            if err.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return undo


def _allow(actions):
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": sorted(actions), "Resource": "*"}]})


def _with_propagation(call, waiting_code):
    """Retry ``call`` while IAM is still propagating and it answers ``waiting_code``."""
    delay = 2.0
    attempt = 0
    while True:
        attempt += 1
        try:
            return call()
        except ClientError as err:
            if err.response["Error"]["Code"] != waiting_code or attempt >= 10:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 25.0)


def _session(sts, role_arn, name):
    """Credentials of a fresh session of the role, retried while its trust propagates."""
    creds = _with_propagation(lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName=name)["Credentials"], "AccessDenied")
    return {"aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"]}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role not allowed ec2:DeleteTransitGatewayPolicyTable is refused UnauthorizedOperation naming
    the action and the table, which stays available; a role that differs only by the action deletes it.
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    label = ctx.unique_name("sim2real-tgwptb-")

    tgw = ec2.create_transit_gateway(
        Description=label, TagSpecifications=_tagging("transit-gateway", label)
    )["TransitGateway"]
    tgw_id = tgw["TransitGatewayId"]
    ctx.on_cleanup(_drop_gateway(ec2, tgw_id))
    assert re.fullmatch(r"tgw-[0-9a-f]{17}", tgw_id), f"the transit gateway id is {tgw_id!r}"
    _wait_for(lambda: _gateway_state(ec2, tgw_id), lambda s: s == "available",
              "the transit gateway", _budget(ctx, 600.0))

    table = ec2.create_transit_gateway_policy_table(
        TransitGatewayId=tgw_id,
        TagSpecifications=_tagging("transit-gateway-policy-table", label),
    )["TransitGatewayPolicyTable"]
    table_id = table["TransitGatewayPolicyTableId"]
    ctx.on_cleanup(_drop_table(ec2, table_id))
    assert re.fullmatch(r"tgw-ptb-[0-9a-f]{17}", table_id), f"the policy table id is {table_id!r}"
    _wait_for(lambda: _table_state(ec2, table_id), lambda s: s == "available",
              "the policy table", _budget(ctx, 300.0))

    caller = sts.get_caller_identity()
    partition = caller["Arn"].split(":")[1]
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]})
    policy = "ptb-access"
    role = label[:64]
    allowed_role = f"{label[:58]}-allow"
    for name, actions in ((role, ["ec2:DescribeTransitGatewayPolicyTables"]),
                          (allowed_role, ["ec2:DescribeTransitGatewayPolicyTables", _ACTION])):
        iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                        Tags=[{"Key": "sim2real", "Value": label}])
        ctx.on_cleanup(_drop_role(iam, name, policy))
        iam.put_role_policy(RoleName=name, PolicyName=policy, PolicyDocument=_allow(actions))
    role_arn = f"arn:{partition}:iam::{ctx.account}:role/{role}"

    signed = _session(sts, role_arn, "ptb-check")
    scoped_ec2 = ctx.client("ec2", creds=signed)
    session_arn = ctx.client("sts", creds=signed).get_caller_identity()["Arn"]
    assert session_arn == f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/ptb-check", (
        f"the assumed session reads as an ARN of shape {session_arn.split(':')[2:3]!r}"
    )

    seen = _with_propagation(lambda: scoped_ec2.describe_transit_gateway_policy_tables(
        TransitGatewayPolicyTableIds=[table_id])["TransitGatewayPolicyTables"],
        "UnauthorizedOperation")
    assert [t["TransitGatewayPolicyTableId"] for t in seen] == [table_id], (
        f"the role's describe of its table returned {len(seen)} tables"
    )

    try:
        answer = scoped_ec2.delete_transit_gateway_policy_table(
            TransitGatewayPolicyTableId=table_id)
    except ClientError as err:
        code, message = err.response["Error"]["Code"], err.response["Error"]["Message"]
    else:
        raise AssertionError(f"the delete without {_ACTION} succeeded: {answer!r}")
    resource = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:transit-gateway-policy-table/{table_id}"
    reason = (
        f"You are not authorized to perform this operation. User: {session_arn} is not authorized "
        f"to perform: {_ACTION} on resource: {resource} because no identity-based policy allows "
        f"the {_ACTION} action. "
    )
    details = _DETAILS.fullmatch(message[len(reason):]) if message.startswith(reason) else None
    assert details is not None, f"the delete without the action answered {code!r}: {message[:600]!r}"
    page, auth_id, encoded = details.group("page", "auth_id", "encoded")
    assert page.endswith(f"#/authorization-details/{auth_id}"), (
        f"the details page {page[-80:]!r} does not name authorization id {auth_id!r}"
    )
    assert (code, message) == (
        "UnauthorizedOperation",
        f"{reason}Go to {page} for complete details, or call the GetRequestAuthorizationDetails "
        f"API with the following authorization id: {auth_id}. "
        f"Encoded authorization failure message: {encoded}",
    ), f"the delete without the action answered {(code, message[:600])!r}"
    decoded = json.loads(sts.decode_authorization_message(EncodedMessage=encoded)["DecodedMessage"])
    context = decoded["context"]
    assert (decoded["allowed"], context["principal"]["arn"], context["resource"]) == (
        False, session_arn, resource
    ), f"the decoded refusal reads allowed={decoded.get('allowed')!r} for the named resource"

    kept = _table_state(ec2, table_id)
    assert kept == "available", f"after the refused delete the table reads {kept!r}"

    allowed_arn = f"arn:{partition}:iam::{ctx.account}:role/{allowed_role}"
    allowed_ec2 = ctx.client("ec2", creds=_session(sts, allowed_arn, "ptb-allowed"))
    gone = _with_propagation(lambda: allowed_ec2.delete_transit_gateway_policy_table(
        TransitGatewayPolicyTableId=table_id)["TransitGatewayPolicyTable"], "UnauthorizedOperation")
    assert gone["TransitGatewayPolicyTableId"] == table_id, (
        f"the allowed role's delete answered for a different table: {gone.get('TransitGatewayPolicyTableId')!r}"
    )
    assert gone["State"] in ("deleting", "deleted"), f"the allowed role's delete answered {gone['State']!r}"
    final = _wait_for(lambda: _table_state(ec2, table_id), lambda s: s == "deleted",
                      "the allowed role's delete", _budget(ctx, 300.0))
    assert final == "deleted", f"the table ended in state {final!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
