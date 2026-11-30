"""team-session-cannot-write-vended-group-owner-can."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "team-session-cannot-write-vended-group-owner-can"
GROUP = "auth_enforcement"
SERVICES = ['iam', 'logs', 'sts']


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """The team session's PutLogEvents into the APPLICATION_LOGS group is refused with exactly
    AccessDeniedException, naming the implicit deny, and stores nothing, while the account's own
    principal writes the same event into the same stream and reads it back.
    """
    g, team, role_name = _estate(ctx)
    owner = ctx.client("logs")
    _poll(lambda: _messages(team, g["runtime"]), lambda m: len(m) >= 2, timeout_s=90.0,
          description="control: the team session is live")
    event = [{"timestamp": int(time.time() * 1000), "message": "sim2real delivered"}]
    got = _error(lambda: team.put_log_events(logGroupName=g["application"],
                                             logStreamName="sim2real-session", logEvents=event))
    want = _no_allow_denied(ctx, role_name, "PutLogEvents",
                            f"{_group_arn(ctx, g['application'])}:log-stream:sim2real-session")
    assert got == want, f"team PutLogEvents returned {got!r}, expected {want!r}"
    assert _messages(owner, g["application"]) == [], "the refused write stored an event"

    owner.put_log_events(logGroupName=g["application"], logStreamName="sim2real-session", logEvents=event)
    got = _poll(lambda: _messages(owner, g["application"]), lambda m: len(m) >= 1, timeout_s=60.0,
                description="control: the owner's write is readable")
    assert got == ["sim2real delivered"], f"owner read back {got!r}"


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
    """The AWS (code, message) fn() raises; an unexpected SUCCESS fails loudly instead of returning."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be rejected, it succeeded: {result!r}")


def _no_allow_denied(ctx, role_name, action, resource):
    """The exact implicit-deny message logs returns to the team session for `action` on
    `resource`: no statement in the role's policy grants it at all, so there is no explicit Deny
    to name."""
    session = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/sim2real-team"
    return ("AccessDeniedException",
            f"User: {session} is not authorized to perform: logs:{action} on resource: {resource} "
            f"because no identity-based policy allows the logs:{action} action")


def _group_arn(ctx, group):
    return f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last={last!r}")
        time.sleep(interval_s)


def _assume(ctx, role_arn):
    """AssumeRole, retrying only AccessDenied for a bounded window: a fresh role's trust policy is
    not assumable at once (measured ~9 s). Returns a logs client signed as the role session."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + 90
    while True:
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-team", DurationSeconds=900)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDenied" and time.monotonic() < deadline:
                time.sleep(3)
                continue
            raise
    return ctx.client("logs", creds={"aws_access_key_id": c["AccessKeyId"],
                                     "aws_secret_access_key": c["SecretAccessKey"],
                                     "aws_session_token": c["SessionToken"]})


def _estate(ctx):
    """The runtime group (one seeded stream) and the two vended groups (one empty stream each),
    plus the team role trusted by this account so a session of it can be minted."""
    logs, iam = ctx.client("logs"), ctx.client("iam")
    tok = ctx.unique_name("sim2real-agentmcp-")
    g = {"runtime": f"/aws/bedrock-agentcore/runtimes/{tok}-DEFAULT",
         "application": f"/aws/vendedlogs/bedrock-agentcore/runtime/APPLICATION_LOGS/{tok}",
         "usage": f"/aws/vendedlogs/bedrock-agentcore/runtime/USAGE_LOGS/{tok}"}
    for name in g.values():
        logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
        ctx.on_cleanup(lambda n=name: logs.delete_log_group(logGroupName=n))
        logs.create_log_stream(logGroupName=name, logStreamName="sim2real-session")
    now = int(time.time() * 1000) - 2 * 3600 * 1000
    logs.put_log_events(logGroupName=g["runtime"], logStreamName="sim2real-session", logEvents=[
        {"timestamp": now, "message": "Traceback (most recent call last):"},
        {"timestamp": now + 3, "message": "ModuleNotFoundError: No module named 'aiohttp'"}])
    role_name, arn = _team_role(ctx, iam, {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    return g, _assume(ctx, arn), role_name


def _messages(client, group):
    out = []
    for page in client.get_paginator("filter_log_events").paginate(logGroupName=group):
        out.extend(e["message"] for e in page.get("events", []))
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
