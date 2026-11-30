"""team-role-logs-read-policy-round-trips."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "team-role-logs-read-policy-round-trips"
GROUP = "environment-fidelity"
SERVICES = ['iam']


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The team role reads back as declared: trust, description, default 3600 s MaxSessionDuration,
    both inline policy names and the read policy; its Deny covers only FilterLogEvents and
    GetLogEvents, with no delivery action.
    """
    iam = ctx.client("iam")
    name, _ = _team_role(ctx, iam, {"Service": "sts.amazonaws.com"})
    role = iam.get_role(RoleName=name)["Role"]
    stmts = role["AssumeRolePolicyDocument"]["Statement"]
    assert stmts == [{"Effect": "Allow", "Principal": {"Service": "sts.amazonaws.com"},
                      "Action": "sts:AssumeRole"}], f"trust policy read back {stmts!r}"
    assert role.get("Description") == "Role for accessing Bedrock AgentCore logs and agent metadata", role
    assert role.get("MaxSessionDuration") == 3600, f"default MaxSessionDuration: {role.get('MaxSessionDuration')!r}"

    listed = sorted(iam.list_role_policies(RoleName=name)["PolicyNames"])
    assert listed == sorted([_READ_POLICY, _AGENT_POLICY]), f"inline policies {listed!r}"
    doc = iam.get_role_policy(RoleName=name, PolicyName=_READ_POLICY)["PolicyDocument"]
    assert doc == _read_policy(ctx.region, ctx.account), f"read policy read back {doc!r}"

    deny = sorted(a for s in doc["Statement"] if s["Effect"] == "Deny" for a in s["Action"])
    assert deny == ["logs:FilterLogEvents", "logs:GetLogEvents"], f"derived Deny actions {deny!r}"
    assert not {"logs:PutLogEvents", "logs:CreateLogStream"} & set(deny), deny


_RES_TAGS = [{"Key": "sim2real", "Value": "true"}, {"Key": "sim2real:check", "Value": CHECK}]
_READ_POLICY = "sim2real-logs-read-policy"
_AGENT_POLICY = "sim2real-agent-read-policy"


def _read_policy(region, account):
    """Allow three log read actions on agentcore/lambda/batch groups; explicitly Deny
    FilterLogEvents/GetLogEvents on the APPLICATION_LOGS and USAGE_LOGS vended groups."""
    lg = f"arn:aws:logs:{region}:{account}:log-group:"
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["logs:DescribeLogGroups", "logs:FilterLogEvents", "logs:GetLogEvents"],
         "Resource": [f"{lg}/aws/bedrock-agentcore/*", f"{lg}/aws/lambda/*", f"{lg}/aws/batch/*"]},
        {"Effect": "Deny", "Action": ["logs:FilterLogEvents", "logs:GetLogEvents"],
         "Resource": [f"{lg}/aws/vendedlogs/bedrock-agentcore/runtime/APPLICATION_LOGS/*",
                      f"{lg}/aws/vendedlogs/bedrock-agentcore/runtime/USAGE_LOGS/*"]}]}


_AGENT_DOC = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["bedrock-agent:ListAgents", "bedrock-agent:GetAgent"], "Resource": "*"}]}


def _team_role(ctx, iam, trust_principal):
    """Mint the team role with both inline policies; return (name, arn). Teardown is registered
    before each create it undoes, so a failed put still deletes the role."""
    name = ctx.unique_name("sim2real-teamrole-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": trust_principal, "Action": "sts:AssumeRole"}]}
    ctx.on_cleanup(lambda: _purge_role(iam, name))
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Description="Role for accessing Bedrock AgentCore logs and agent metadata",
                          Tags=_RES_TAGS)["Role"]["Arn"]
    iam.put_role_policy(RoleName=name, PolicyName=_READ_POLICY,
                        PolicyDocument=json.dumps(_read_policy(ctx.region, ctx.account)))
    iam.put_role_policy(RoleName=name, PolicyName=_AGENT_POLICY, PolicyDocument=json.dumps(_AGENT_DOC))
    return name, arn


def _purge_role(iam, name):
    try:
        for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=p)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _error_code(fn):
    """The AWS error code fn() raises; an unexpected SUCCESS fails loudly instead of returning."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected the call to be rejected, it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
