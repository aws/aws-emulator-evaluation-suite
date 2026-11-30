"""team-role-deny-simulates-reads-explicit-delivery-implicit."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "team-role-deny-simulates-reads-explicit-delivery-implicit"
GROUP = "environment-fidelity"
SERVICES = ['iam']


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """SimulatePrincipalPolicy on the team role: log reads on the vended groups are explicitDeny by
    the read policy, runtime-group reads are allowed, and PutLogEvents/CreateLogStream on a vended
    group are implicitDeny with no matched statement (the Deny governs reads, not delivery).
    """
    iam = ctx.client("iam")
    name, arn = _team_role(ctx, iam, {"Service": "sts.amazonaws.com"})
    lg = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:"
    tok = ctx.unique_name("sim2real-agentmcp-")
    app = f"{lg}/aws/vendedlogs/bedrock-agentcore/runtime/APPLICATION_LOGS/{tok}"
    usage = f"{lg}/aws/vendedlogs/bedrock-agentcore/runtime/USAGE_LOGS/{tok}"
    runtime = f"{lg}/aws/bedrock-agentcore/runtimes/{tok}-DEFAULT"
    src = f"role_{name}_{_READ_POLICY}"

    for action in ("logs:FilterLogEvents", "logs:GetLogEvents"):
        for res in (app, usage):
            got = _decide(iam, arn, action, res)
            assert got == ("explicitDeny", [src]), f"{action} on {res!r}: {got!r}"
        got = _decide(iam, arn, action, runtime)
        assert got == ("allowed", [src]), f"{action} on the runtime group: {got!r}"
    for action in ("logs:PutLogEvents", "logs:CreateLogStream"):
        got = _decide(iam, arn, action, app)
        assert got == ("implicitDeny", []), f"{action} on the APPLICATION_LOGS group: {got!r}"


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


def _decide(iam, arn, action, resource):
    """(EvalDecision, [source policy ids that matched]) from SimulatePrincipalPolicy."""
    r = iam.simulate_principal_policy(PolicySourceArn=arn, ActionNames=[action], ResourceArns=[resource])
    res = r["EvaluationResults"]
    assert len(res) == 1, f"one action/resource pair should evaluate once, got {res!r}"
    return res[0]["EvalDecision"], sorted(m["SourcePolicyId"] for m in res[0].get("MatchedStatements", []))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
