"""create-gateway-without-pass-role-on-execution-role-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-gateway-without-pass-role-on-execution-role-denied"
GROUP = "permission-chain"
SERVICES = ["bedrock-agentcore-control", "iam"]

_SESSION = "sim2real-gateway-builder"
_BUSY = ("CREATING", "UPDATING", "DELETING")


def _denial(fn, on_accept):
    """(code, message) of the refusal ``fn`` raises; an acceptance is cleaned up and fails."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    on_accept(resp)
    raise AssertionError(f"CreateGateway was expected to be refused but returned {resp.get('status')!r}")


def _builder_creds(sts, role_arn):
    """Assume the builder role, waiting a bounded time for its trust policy to take effect."""
    delay = 1.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
            continue
        return {
            "aws_access_key_id": c["AccessKeyId"],
            "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"],
        }
    raise AssertionError("the builder role could not be assumed")


def _drop_gateway(bac, gateway_id):
    """Delete the gateway once it is settled and wait until it reads as not found."""
    deadline = time.monotonic() + 300
    while True:
        try:
            status = bac.get_gateway(gatewayIdentifier=gateway_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in _BUSY:
            try:
                bac.delete_gateway(gatewayIdentifier=gateway_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"gateway still present in status {status!r} after 300 s")
        time.sleep(2)


def _builder_role(ctx, iam, partition, prefix, statements):
    """A role this account may assume, carrying ``statements`` inline; returns (name, arn)."""
    name = ctx.unique_name(prefix)
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.put_role_policy(
        RoleName=name, PolicyName="gateway-builder",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="gateway-builder"))
    return name, arn


def _gateway_names(bac):
    names, token = set(), None
    while True:
        page = bac.list_gateways(**({"nextToken": token} if token else {}))
        names.update(g["name"] for g in page["items"])
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGateway is denied when the caller may not iam:PassRole the execution role and creates
    nothing, while the identical request from a twin caller granted PassRole on it succeeds.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-permissions.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    bac = ctx.client("bedrock-agentcore-control")

    exec_name = ctx.unique_name("sim2real-xsvc-gwexec-")
    exec_arn = iam.create_role(
        RoleName=exec_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=exec_name))
    partition = exec_arn.split(":")[1]

    build_grant = {
        "Effect": "Allow",
        # Gateway creation also creates the gateway's workload identity as the caller.
        "Action": "bedrock-agentcore:*",
        "Resource": "*",
    }
    pass_grant = {"Effect": "Allow", "Action": "iam:PassRole", "Resource": exec_arn}
    denied_name, denied_arn = _builder_role(ctx, iam, partition, "sim2real-xsvc-gwbuild-", [build_grant])
    _, allowed_arn = _builder_role(
        ctx, iam, partition, "sim2real-xsvc-gwpass-", [build_grant, pass_grant]
    )
    denied = ctx.client("bedrock-agentcore-control", creds=_builder_creds(sts, denied_arn))
    allowed = ctx.client("bedrock-agentcore-control", creds=_builder_creds(sts, allowed_arn))
    gw_name = ctx.unique_name("sim2real-xsvc-gw-")[:48]

    def create(client):
        return client.create_gateway(
            name=gw_name, roleArn=exec_arn, authorizerType="AWS_IAM", protocolType="MCP",
            tags={"sim2real": CHECK},
        )

    def adopt(resp):
        ctx.on_cleanup(lambda gid=resp["gatewayId"]: _drop_gateway(bac, gid))

    pass_role_denial = (
        f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{denied_name}/{_SESSION} is not "
        f"authorized to perform: iam:PassRole on resource: {exec_arn} because no identity-based "
        "policy allows the iam:PassRole action"
    )
    # The builder's own CreateGateway grant propagates first; the PassRole denial is what is graded.
    delay = 1.0
    for _ in range(10):
        code, message = _denial(lambda: create(denied), adopt)
        if "iam:PassRole" in message:
            break
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    assert (code, message) == ("AccessDeniedException", pass_role_denial), (
        f"CreateGateway without iam:PassRole returned {(code, message)!r}, "
        f"expected AccessDeniedException naming iam:PassRole on the execution role"
    )
    listed = _gateway_names(bac)
    assert gw_name not in listed, "a gateway with the denied request's name was created anyway"

    created = None
    delay = 1.0
    for attempt in range(10):
        try:
            created = create(allowed)
            break
        except ClientError as exc:
            # The twin's grants take a moment to apply to its new session.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    gateway_id = created["gatewayId"]
    ctx.on_cleanup(lambda: _drop_gateway(bac, gateway_id))

    deadline = time.monotonic() + 240
    while True:
        gw = bac.get_gateway(gatewayIdentifier=gateway_id)
        if gw["status"] == "READY":
            break
        assert time.monotonic() < deadline, (
            f"gateway still {gw['status']!r} after 240 s: {gw.get('statusReasons')!r}"
        )
        time.sleep(2)
    assert gw["roleArn"] == exec_arn, "the gateway does not carry the execution role it was passed"
    assert gw["name"] == gw_name, f"gateway name read back as {gw['name']!r}, expected {gw_name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
