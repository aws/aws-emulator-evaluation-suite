"""team-role-delete-with-inline-policies-conflict."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "team-role-delete-with-inline-policies-conflict"
GROUP = "environment-fidelity"
SERVICES = ['iam']


_DELETE_CONFLICT_MSG = "Cannot delete entity, must delete policies first."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteRole is rejected with DeleteConflict while either inline policy remains; removing
    only one still leaves the other blocking the delete, and the identical call succeeds, with
    GetRole answering NoSuchEntity, only once both are gone."""
    iam = ctx.client("iam")
    name, _ = _team_role(ctx, iam, {"Service": "sts.amazonaws.com"})

    code, msg = _error(lambda: iam.delete_role(RoleName=name))
    assert code == "DeleteConflict", f"DeleteRole with two inline policies returned {code!r}"
    assert msg == _DELETE_CONFLICT_MSG, f"unexpected DeleteConflict message {msg!r}"
    listed = sorted(iam.list_role_policies(RoleName=name)["PolicyNames"])
    assert listed == sorted([_READ_POLICY, _AGENT_POLICY]), f"after the refused delete: {listed!r}"

    # Removing only ONE of the two dependents must still leave the delete blocked.
    iam.delete_role_policy(RoleName=name, PolicyName=_READ_POLICY)
    code, msg = _error(lambda: iam.delete_role(RoleName=name))
    assert code == "DeleteConflict", f"DeleteRole with one inline policy remaining returned {code!r}"
    assert msg == _DELETE_CONFLICT_MSG, f"unexpected DeleteConflict message {msg!r}"
    listed = iam.list_role_policies(RoleName=name)["PolicyNames"]
    assert listed == [_AGENT_POLICY], f"after the second refused delete: {listed!r}"

    # Only once the LAST dependent is gone does the identical delete call succeed.
    iam.delete_role_policy(RoleName=name, PolicyName=_AGENT_POLICY)
    iam.delete_role(RoleName=name)
    code, msg = _error(lambda: iam.get_role(RoleName=name))
    assert code == "NoSuchEntity", f"GetRole after a clean delete returned {code!r}"
    assert msg == f"The role with name {name} cannot be found.", f"unexpected NoSuchEntity message {msg!r}"


_RES_TAGS = [{"Key": "sim2real", "Value": "true"}, {"Key": "sim2real:check", "Value": CHECK}]
_READ_POLICY = "sim2real-logs-read-policy"
_AGENT_POLICY = "sim2real-agent-read-policy"


def _read_policy(region, account):
    """The team role's logs policy as the stack declares it: an Allow on three read
    actions for /aws/bedrock-agentcore/*, /aws/lambda/* and /aws/batch/*, and an explicit Deny of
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


def _error(fn):
    """The AWS error (code, message) fn() raises; an unexpected SUCCESS fails loudly instead of
    returning."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected the call to be rejected, it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
