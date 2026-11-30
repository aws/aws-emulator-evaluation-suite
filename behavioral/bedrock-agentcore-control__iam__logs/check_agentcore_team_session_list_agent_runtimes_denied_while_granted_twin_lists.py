"""agentcore-team-session-list-agent-runtimes-denied-while-granted-twin-lists."""
from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agentcore-team-session-list-agent-runtimes-denied-while-granted-twin-lists"
GROUP = "auth_enforcement"
SERVICES = ["bedrock-agentcore-control", "iam", "logs"]

#: A fresh role is assumable, and its policy reaches each service, within seconds to a few minutes
#: (over 240 s for bedrock-agentcore); the bound covers the tail, not an asserted latency.
_PROPAGATION_DEADLINE_S = 480.0
_RES_TAGS = [{"Key": "sim2real", "Value": "true"}, {"Key": "sim2real:check", "Value": CHECK}]
_READ_POLICY = "sim2real-logs-read-policy"
_AGENT_POLICY = "sim2real-agent-read-policy"
_EVENT = "ModuleNotFoundError: No module named 'aiohttp'"
#: The one thing the twin adds to the scenario's agent policy.
_AGENTCORE_GRANT = {"Effect": "Allow", "Action": "bedrock-agentcore:ListAgentRuntimes", "Resource": "*"}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A team-role session granted only bedrock-agent reads gets the exact ListAgentRuntimes denial.

    The same session reads the runtime log group, and a twin role adding only that one action lists
    what the owner lists around it; the twin is polled to allowed first, ruling out propagation lag.
    """
    logs, iam = ctx.client("logs"), ctx.client("iam")
    bac = ctx.client("bedrock-agentcore-control")
    group = _runtime_group(ctx, logs)
    team_role = _team_role(ctx, iam, extra=None)
    twin_role = _team_role(ctx, iam, extra=_AGENTCORE_GRANT)
    team, twin = _session(ctx, team_role["arn"]), _session(ctx, twin_role["arn"])

    # Positive control 1: both sessions are live and the logs Allow applies to each.
    for who, creds in (("team", team), ("twin", twin)):
        msgs = _poll(lambda c=creds: _messages(ctx.client("logs", creds=c), group),
                     lambda m: m is not None and _EVENT in m, timeout_s=_PROPAGATION_DEADLINE_S,
                     description=f"the {who} session reading the runtime group")
        assert msgs == [_EVENT], f"the {who} session should read the seeded event, read {msgs!r}"
    # Positive control 2: the twin's identical call is allowed and lists what the owner lists.
    twin_bac = ctx.client("bedrock-agentcore-control", creds=twin)
    _poll(lambda: _allowed_names(twin_bac), lambda n: n is not None, timeout_s=_PROPAGATION_DEADLINE_S,
          description="the twin session's ListAgentRuntimes allowed")
    # The twin's walk is bracketed by two owner walks, so runtimes other callers create or delete
    # meanwhile may appear in either owner walk; every runtime in both must be in the twin's.
    before = set(_runtime_names(bac))
    names = _runtime_names(twin_bac)
    after = set(_runtime_names(bac))
    assert len(names) == len(set(names)), f"the granted twin's walk repeats a runtime: {names!r}"
    assert before & after <= set(names) <= before | after, (
        f"the granted twin should list what the owner lists: twin {names!r}, owner before "
        f"{sorted(before)!r}, owner after {sorted(after)!r}")

    # The refusal: the scenario's agent policy grants bedrock-agent:*, not bedrock-agentcore:*.
    granted = iam.get_role_policy(RoleName=team_role["name"], PolicyName=_AGENT_POLICY)["PolicyDocument"]
    actions = sorted(a for s in granted["Statement"] for a in _as_list(s["Action"]))
    assert actions == ["bedrock-agent:GetAgent", "bedrock-agent:ListAgents"], (
        f"the team role's agent policy should grant only the two bedrock-agent reads, it grants {actions!r}")
    code, msg = _refusal(lambda: ctx.client("bedrock-agentcore-control", creds=team).list_agent_runtimes())
    want = ("AccessDeniedException",
            f"User: arn:aws:sts::{ctx.account}:assumed-role/{team_role['name']}/sim2real-team is not "
            f"authorized to perform: bedrock-agentcore:ListAgentRuntimes on resource: "
            f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:runtime/* because no "
            f"identity-based policy allows the bedrock-agentcore:ListAgentRuntimes action")
    assert (code, msg) == want, (
        f"ListAgentRuntimes by the team session: got {(code, msg)!r}, expected {want!r}")


def _read_policy(region, account):
    """The team role's logs policy as the scenario's stack declares it."""
    lg = f"arn:aws:logs:{region}:{account}:log-group:"
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["logs:DescribeLogGroups", "logs:FilterLogEvents", "logs:GetLogEvents"],
         "Resource": [f"{lg}/aws/bedrock-agentcore/*", f"{lg}/aws/lambda/*", f"{lg}/aws/batch/*"]},
        {"Effect": "Deny", "Action": ["logs:FilterLogEvents", "logs:GetLogEvents"],
         "Resource": [f"{lg}/aws/vendedlogs/bedrock-agentcore/runtime/APPLICATION_LOGS/*",
                      f"{lg}/aws/vendedlogs/bedrock-agentcore/runtime/USAGE_LOGS/*"]}]}


#: The scenario's agent-metadata policy, verbatim: the bedrock-agent (Agents for Bedrock) reads.
_AGENT_DOC = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["bedrock-agent:ListAgents", "bedrock-agent:GetAgent"], "Resource": "*"}]}


def _runtime_group(ctx, logs):
    """A runtime group (the name shape AgentCore uses) holding one seeded event."""
    group = f"/aws/bedrock-agentcore/runtimes/{ctx.unique_name('sim2real_agentmcp_').replace('-', '_')}-DEFAULT"
    ctx.on_cleanup(lambda: _drop(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    logs.create_log_stream(logGroupName=group, logStreamName="sim2real-session")
    logs.put_log_events(logGroupName=group, logStreamName="sim2real-session",
                        logEvents=[{"timestamp": int(time.time() * 1000) - 60_000, "message": _EVENT}])
    return group


def _team_role(ctx, iam, *, extra):
    """The team role with both scenario inline policies; `extra` appends one statement to the
    agent policy (the twin), None leaves it verbatim."""
    role = ctx.unique_name("sim2real-teamrole-")
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_RES_TAGS,
                          Description="Role for accessing Bedrock AgentCore logs and agent metadata")["Role"]["Arn"]
    iam.put_role_policy(RoleName=role, PolicyName=_READ_POLICY,
                        PolicyDocument=json.dumps(_read_policy(ctx.region, ctx.account)))
    agent = {"Version": "2012-10-17", "Statement": _AGENT_DOC["Statement"] + ([extra] if extra else [])}
    iam.put_role_policy(RoleName=role, PolicyName=_AGENT_POLICY, PolicyDocument=json.dumps(agent))
    return {"name": role, "arn": arn}


def _session(ctx, role_arn):
    """AssumeRole, retrying ONLY the not-yet-assumable refusal of a fresh role, bounded."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-team")["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() >= deadline:
                raise
        time.sleep(3)


def _messages(team_logs, group):
    """The runtime group's messages as the session reads them; None while still refused."""
    try:
        return [e["message"] for e in team_logs.filter_log_events(logGroupName=group)["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "AccessDeniedException":
            return None
        raise


def _runtime_names(bac):
    names = []
    for page in bac.get_paginator("list_agent_runtimes").paginate():
        names.extend(r["agentRuntimeName"] for r in page["agentRuntimes"])
    return sorted(names)


def _allowed_names(bac):
    """_runtime_names, or None while the grant has not reached the session yet."""
    try:
        return _runtime_names(bac)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "AccessDeniedException":
            return None
        raise


def _as_list(v):
    return [v] if isinstance(v, str) else list(v)


def _refusal(fn):
    """(code, message) of the error fn() raises; RAISES if fn() succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call was expected to be refused, but it succeeded")


def _poll(probe, predicate, *, timeout_s, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last={last!r}")
        time.sleep(interval_s)


def _drop(fn, gone_code):
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != gone_code:
            raise


def _drop_role(iam, role):
    try:
        for p in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=p)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
