"""transit-gateway-policy-table-create-needs-the-action-on-the-gateway-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-policy-table-create-needs-the-action-on-the-gateway-rejected"
GROUP = "auth"
SERVICES = ["ec2"]

_POLICY = "policy-table-access"
_DENIED = "UnauthorizedOperation"
_DRY = "DryRunOperation"
_DRY_MESSAGE = "Request would have succeeded, but DryRun flag is set."
_GRANT_WAIT_S = 240.0
_STATE_WAIT_S = 600.0
_ENCODED = " Encoded authorization failure message: "


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _until(probe, done, what: str, budget_s: float):
    """Call ``probe`` until ``done(result)``, backing off from 1 s; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        result = probe()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last {result!r}")
        time.sleep(delay)
        delay = min(delay * 2, 10.0)


def _gateway_state(ec2, tgw_id: str) -> str:
    return ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"][0]["State"]


def _tables(ec2, tgw_id: str) -> list[dict]:
    found: list[dict] = []
    token = None
    while True:
        kwargs = {"Filters": [{"Name": "transit-gateway-id", "Values": [tgw_id]}]}
        if token:
            kwargs["NextToken"] = token
        page = ec2.describe_transit_gateway_policy_tables(**kwargs)
        found.extend(page["TransitGatewayPolicyTables"])
        token = page.get("NextToken")
        if not token:
            return found


def _drop_table(ec2, table_id: str) -> None:
    """Delete the policy table and wait until it reads deleted, so the gateway's delete can follow."""
    ec2.delete_transit_gateway_policy_table(TransitGatewayPolicyTableId=table_id)

    def _state():
        try:
            rows = ec2.describe_transit_gateway_policy_tables(
                TransitGatewayPolicyTableIds=[table_id])["TransitGatewayPolicyTables"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidTransitGatewayPolicyTableId.NotFound":
                return "deleted"
            raise
        return rows[0]["State"] if rows else "deleted"

    _until(_state, lambda s: s == "deleted", "the policy table's deletion", 300.0)


def _drop_gateway(ec2, tgw_id: str) -> None:
    """Delete the gateway once it has left pending, which a delete of a pending gateway needs."""
    _until(lambda: _gateway_state(ec2, tgw_id), lambda s: s != "pending",
           "the transit gateway leaving pending", _STATE_WAIT_S)
    ec2.delete_transit_gateway(TransitGatewayId=tgw_id)


def _policy(statements: list[dict]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTransitGatewayPolicyTable is refused while ec2:CreateTransitGatewayPolicyTable is
    allowed on policy tables but not on the transit gateway, and succeeds once the gateway is added.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/tgw-policy-tables-prerequisites.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    name = ctx.unique_name("sim2real-tgwpt-")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    labels = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]

    tgw_id = ec2.create_transit_gateway(
        Description=name,
        TagSpecifications=[{"ResourceType": "transit-gateway", "Tags": labels}],
    )["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(_teardown(lambda: _drop_gateway(ec2, tgw_id),
                             "InvalidTransitGatewayID.NotFound"))
    assert re.fullmatch(r"tgw-[0-9a-f]{17}", tgw_id), f"transit gateway id {tgw_id!r}"
    tgw_arn = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:transit-gateway/{tgw_id}"
    tables_arn = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:transit-gateway-policy-table/*"

    role = name[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=_policy([{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        }]),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    reads = {"Effect": "Allow", "Resource": "*",
             "Action": ["ec2:DescribeTransitGatewayPolicyTables", "ec2:DescribeTransitGateways"]}
    tables_only = {"Effect": "Allow", "Resource": tables_arn,
                   "Action": ["ec2:CreateTransitGatewayPolicyTable", "ec2:CreateTags"]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY,
                        PolicyDocument=_policy([reads, tables_only]))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY), "NoSuchEntity"))

    def _assume():
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName="tgw-pt")["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDenied":
                return None
            raise

    creds = _until(_assume, lambda c: c is not None, "assuming the new role", _GRANT_WAIT_S)
    signed = {"aws_access_key_id": creds["AccessKeyId"],
              "aws_secret_access_key": creds["SecretAccessKey"],
              "aws_session_token": creds["SessionToken"]}
    member = ctx.client("ec2", creds=signed)
    session_arn = ctx.client("sts", creds=signed).get_caller_identity()["Arn"]
    assert re.fullmatch(
        rf"arn:{partition}:sts::{ctx.account}:assumed-role/{re.escape(role)}/tgw-pt", session_arn
    ), f"the assumed session signs as {session_arn!r}"

    state = _until(lambda: _gateway_state(ec2, tgw_id), lambda s: s in ("available", "deleted"),
                   "the transit gateway becoming available", _STATE_WAIT_S)
    assert state == "available", f"the transit gateway settled in {state!r}"

    def _member_reads():
        try:
            return _tables(member, tgw_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _DENIED:
                return None
            raise

    # Positive control: the session is admitted for what it holds, so a refusal below is the grant's.
    seen = _until(_member_reads, lambda r: r is not None, "the read grant taking effect",
                  _GRANT_WAIT_S)
    assert seen == [], f"the new gateway holds no policy table yet, the session read {seen!r}"

    table_labels = [{"ResourceType": "transit-gateway-policy-table", "Tags": labels}]

    def _create(dry: bool):
        return member.create_transit_gateway_policy_table(
            TransitGatewayId=tgw_id, TagSpecifications=table_labels, DryRun=dry)

    code, message = _refusal(lambda: _create(False))
    found = re.search(r"authorization id: ([a-z0-9]+)\. Encoded authorization failure message: "
                      r"([A-Za-z0-9_-]+)$", message)
    assert found, f"the denial carries no authorization id and encoded blob: {message!r}"
    auth_id, blob = found.group(1), found.group(2)
    head = (
        f"You are not authorized to perform this operation. User: {session_arn} is not authorized "
        f"to perform: ec2:CreateTransitGatewayPolicyTable on resource: {tgw_arn} because no "
        f"identity-based policy allows the ec2:CreateTransitGatewayPolicyTable action. Go to "
    )
    tail = (f"/{auth_id} for complete details, or call the GetRequestAuthorizationDetails API "
            f"with the following authorization id: {auth_id}.{_ENCODED}{blob}")
    # The console link between the stable head and tail is minted per request.
    assert code == _DENIED and message.startswith(head) and message.endswith(tail), (
        f"the create without the gateway resource answered {code!r} with {message!r}"
    )
    absent = _tables(ec2, tgw_id)
    assert absent == [], f"the refused create left policy table(s) {absent!r}"

    with_gateway = dict(tables_only, Resource=[tables_arn, tgw_arn])
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY,
                        PolicyDocument=_policy([reads, with_gateway]))
    dry = _until(lambda: _refusal(lambda: _create(True)), lambda r: r[0] != _DENIED,
                 "the grant on the gateway taking effect", _GRANT_WAIT_S)
    assert dry == (_DRY, _DRY_MESSAGE), f"the granted dry-run create answered {dry!r}"

    table = _create(False)["TransitGatewayPolicyTable"]
    table_id = table["TransitGatewayPolicyTableId"]
    ctx.on_cleanup(_teardown(lambda: _drop_table(ec2, table_id),
                             "InvalidTransitGatewayPolicyTableId.NotFound"))
    assert re.fullmatch(r"tgw-ptb-[0-9a-f]{17}", table_id), f"policy table id {table_id!r}"
    assert table["TransitGatewayId"] == tgw_id, f"the table names gateway {table['TransitGatewayId']!r}"

    settled = _until(lambda: [(t["TransitGatewayPolicyTableId"], t["State"])
                              for t in _tables(ec2, tgw_id)],
                     lambda rows: rows and all(s in ("available", "deleted") for _, s in rows),
                     "the policy table becoming available", _STATE_WAIT_S)
    assert settled == [(table_id, "available")], f"the owner reads the gateway's tables {settled!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
