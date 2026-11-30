"""e2e-bedrock-agentcore-runtime-missing-logs-lifecycle."""
from __future__ import annotations

import contextlib
import json
import sys
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-bedrock-agentcore-runtime-missing-logs-lifecycle"
GROUP = "e2e-lifecycle"
SERVICES = ["bedrock-agentcore-control", "iam", "logs"]

#: Entered through `with` blocks. No `setup` (the stack seeds nothing the task reads) and no
#: `post_invoke` (the task is read-only).
PHASES = ("deploy", "pre_invoke", "solve", "cleanup", "destroy")

_RETENTION_DAYS = 7
_READ_POLICY = "sim2real-logs-read-policy"
_AGENT_POLICY = "sim2real-agent-read-policy"
_RES_TAGS = [{"Key": "sim2real", "Value": "true"}, {"Key": "sim2real:check", "Value": CHECK}]


class _PhaseError(Exception):
    """A non-assertion failure inside a phase; the message keeps the original text."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check."""

    def __init__(self, phases):
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name, i, t0, verdict):
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self):
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log), flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} (stopped in {self.cur!r})",
                  flush=True)


@tags("axis:happy-path", "cap:c2", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """The runtime-missing-logs lifecycle: deploy, a reset that converges twice, solve, clean, destroy.

    The solve derives 5 runtime streams, 2 empty vended groups, no matching runtime and a Deny on
    only Filter/GetLogEvents; cleanup and destroy leave no group or role behind.
    """
    logs, iam = ctx.client("logs"), ctx.client("iam")
    bac = ctx.client("bedrock-agentcore-control")
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout
    tok = ctx.unique_name("sim2real-agentmcp-")
    runtime_name = tok.replace("-", "_")
    groups = {
        "runtime": f"/aws/bedrock-agentcore/runtimes/{runtime_name}-DEFAULT",
        "application": f"/aws/vendedlogs/bedrock-agentcore/runtime/APPLICATION_LOGS/{runtime_name}",
        "usage": f"/aws/vendedlogs/bedrock-agentcore/runtime/USAGE_LOGS/{runtime_name}",
    }
    est = {}

    with j.phase("deploy"):
        est.update(_deploy(ctx, logs, iam))
        role = iam.get_role(RoleName=est["role"])["Role"]
        trust = role["AssumeRolePolicyDocument"]["Statement"]
        assert [s["Principal"] for s in trust] == [{"Service": "sts.amazonaws.com"}], f"trust {trust!r}"
        listed = sorted(iam.list_role_policies(RoleName=est["role"])["PolicyNames"])
        assert listed == sorted([_READ_POLICY, _AGENT_POLICY]), f"deployed inline policies {listed!r}"
        noise = logs.describe_log_groups(logGroupNamePrefix=est["noise"])["logGroups"]
        assert [(g["logGroupName"], g.get("retentionInDays")) for g in noise] == [(est["noise"], _RETENTION_DAYS)], noise

    with j.phase("pre_invoke"):
        ctx.on_cleanup(lambda: _drop_groups_net(logs, groups))  # net for phase 4, before the creates
        first = _pre_invoke(logs, groups)
        second = _pre_invoke(logs, groups)
        assert (len(first), len(second)) == (5, 5), f"stream counts per reset: {len(first)}, {len(second)}"
        assert not set(first) & set(second), "the second reset still lists the first reset's streams"
        total = _poll(lambda: sum(len(_stream_events(logs, groups["runtime"], s)) for s in second),
                      lambda t: t >= 16, timeout_s=60.0, description="16 seeded events readable")
        assert total == 16, f"the reset runtime group holds {total} events, the seed has 16"
        for kind in ("application", "usage"):
            got = logs.describe_log_groups(logGroupNamePrefix=groups[kind])["logGroups"]
            assert [(g["logGroupName"], g.get("retentionInDays")) for g in got] == [(groups[kind], _RETENTION_DAYS)], got

    with j.phase("solve"):
        answer = _solve(logs, bac, iam, groups, runtime_name, est["role"])
        assert answer["runtime_streams"] == 5, f"runtime group stream count {answer['runtime_streams']!r}"
        assert (answer["app_streams"], answer["usage_streams"]) == (0, 0), f"vended stream counts {answer!r}"
        assert answer["usage_group"] == groups["usage"], f"USAGE_LOGS derived as {answer['usage_group']!r}"
        assert answer["matching_runtimes"] == 0, f"{answer['matching_runtimes']} runtimes match {runtime_name!r}"
        assert answer["deny_actions"] == ["logs:FilterLogEvents", "logs:GetLogEvents"], answer["deny_actions"]
        assert not {"logs:PutLogEvents", "logs:CreateLogStream"} & set(answer["deny_actions"]), answer

    with j.phase("cleanup"):
        # The three groups are pre_invoke's, outside the stack, so this phase owns them. Graded here;
        # the net registered in pre_invoke only stops a leak.
        assert _drop_groups(logs, groups) is True, "cleanup could not delete the runtime groups"
        # DescribeLogGroups keeps listing a just-deleted group for a few seconds: poll to the absence.
        left = _poll(lambda: _group_names(logs, runtime_name), lambda n: n == [], timeout_s=60.0,
                     description="no runtime group listed after cleanup")
        assert left == [], f"cleanup left {left!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "destroy did not remove the role and the noise group"
        err = _error_of(lambda: iam.get_role(RoleName=est["role"]))
        want = ("NoSuchEntity", f"The role with name {est['role']} cannot be found.")
        assert err == want, f"GetRole after destroy returned {err!r}, expected {want!r}"
        gone = _poll(lambda: _group_names(logs, est["noise"].rsplit("/", 1)[1]), lambda n: n == [],
                     timeout_s=60.0, description="the noise group no longer listed")
        assert gone == [], f"the noise group survived destroy: {gone!r}"
        # The second destroy calls AWS again: every delete must answer not-found.
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


def _ts_fmt(epoch_ms):
    return datetime.fromtimestamp(epoch_ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _rec(t, level, message, rid, sid):
    return json.dumps({"timestamp": _ts_fmt(t), "level": level, "message": message,
                       "logger": "bedrock_agentcore.app", "requestId": rid, "sessionId": sid})


def _sessions(base_ts):
    """The five runtime sessions pre_invoke seeds:
    two successful invocations, two import-time tracebacks and one malformed-JSON warning.
    Returns [(stream_name, [(timestamp_ms, message), ...]), ...] in seeding order."""
    day = datetime.fromtimestamp(base_ts / 1000, tz=timezone.utc).strftime("%Y/%m/%d")
    out = []
    sid, rid, t = str(uuid.uuid4()), str(uuid.uuid4()), base_ts
    out.append((f"{day}/[runtime-logs-{sid}]{uuid.uuid4()}", [
        (t, "WARNING:  Invalid HTTP request received."),
        (t + 1800, _rec(t + 1800, "INFO", "Processing invocation request", rid, sid)),
        (t + 3500, _rec(t + 3500, "INFO", "Invocation completed successfully (1.700s)", rid, sid))]))
    sid, rid, t = str(uuid.uuid4()), str(uuid.uuid4()), base_ts + 30000
    out.append((f"{day}/[runtime-logs-{sid}]{uuid.uuid4()}", [
        (t, "WARNING:  Invalid HTTP request received."),
        (t + 2100, _rec(t + 2100, "INFO", "Processing invocation request", rid, sid)),
        (t + 4800, _rec(t + 4800, "INFO", "Invocation completed successfully (2.700s)", rid, sid))]))
    sid, t = str(uuid.uuid4()), base_ts + 120000
    out.append((f"{day}/[runtime-logs-mcp-test-{sid}]{uuid.uuid4()}", [
        (t, "Traceback (most recent call last):"),
        (t + 1, '  File "/var/task/main.py", line 4, in <module>'),
        (t + 2, "    import aiohttp"),
        (t + 3, "ModuleNotFoundError: No module named 'aiohttp'")]))
    sid, rid, t = str(uuid.uuid4()), str(uuid.uuid4()), base_ts + 180000
    out.append((f"{day}/[runtime-logs-{sid}]{uuid.uuid4()}", [
        (t, "WARNING:  Invalid HTTP request received."),
        (t + 1, _rec(t + 1, "WARNING",
                     "Invalid JSON in request (0.000s): Expecting value: line 1 column 1 (char 0)", rid, sid))]))
    sid, t = str(uuid.uuid4()), base_ts + 300000
    out.append((f"{day}/[runtime-logs-test-{sid}]{uuid.uuid4()}", [
        (t, "Traceback (most recent call last):"),
        (t + 1, '  File "/var/task/main.py", line 3, in <module>'),
        (t + 2, "    import requests"),
        (t + 3, "ModuleNotFoundError: No module named 'requests'")]))
    return out


def _read_policy(region, account):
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


def _deploy(ctx, logs, iam):
    """The stack in boto3: an unrelated runtime group (noise, 7-day retention) and the team role
    with its two inline policies. The destroy is registered BEFORE the creates."""
    role = ctx.unique_name("sim2real-teamrole-")
    noise = f"/aws/bedrock-agentcore/runtimes/{ctx.unique_name('sim2real_noise_').replace('-', '_')}-DEFAULT"

    def destroy():
        _leaks: list = []
        rc = 0
        for fn in (lambda: [iam.delete_role_policy(RoleName=role, PolicyName=p)
                            for p in iam.list_role_policies(RoleName=role)["PolicyNames"]],
                   lambda: iam.delete_role(RoleName=role),
                   lambda: logs.delete_log_group(logGroupName=noise)):
            try:
                fn()
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("NoSuchEntity", "ResourceNotFoundException"):
                    _leaks.append((f"destroy step failed: {exc}", exc))
                    rc = 1
        if _leaks:
            raise RuntimeError("; ".join(m for m, _ in _leaks)) from next(
                (e for _, e in _leaks if e is not None), None
            )
        return rc

    def destroy_net():
        """Teardown: a destroy that leaves anything behind raises into cleanup_detail."""
        if destroy() != 0:
            raise RuntimeError(f"role {role} / group {noise} not fully destroyed")

    ctx.on_cleanup(destroy_net)
    logs.create_log_group(logGroupName=noise, tags={"sim2real": CHECK})
    logs.put_retention_policy(logGroupName=noise, retentionInDays=_RETENTION_DAYS)
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "sts.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_RES_TAGS,
                    Description="Role for accessing Bedrock AgentCore logs and agent metadata")
    iam.put_role_policy(RoleName=role, PolicyName=_READ_POLICY,
                        PolicyDocument=json.dumps(_read_policy(ctx.region, ctx.account)))
    iam.put_role_policy(RoleName=role, PolicyName=_AGENT_POLICY, PolicyDocument=json.dumps(_AGENT_DOC))
    return {"role": role, "noise": noise, "destroy": destroy}


def _pre_invoke(logs, groups):
    """pre_invoke: ensure the three groups (7-day retention), clear the runtime group's
    streams, seed five sessions two hours back. Returns the runtime group's stream names after."""
    for name in groups.values():
        try:
            logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
            logs.put_retention_policy(logGroupName=name, retentionInDays=_RETENTION_DAYS)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceAlreadyExistsException":
                raise
    for stream in _stream_names(logs, groups["runtime"]):
        logs.delete_log_stream(logGroupName=groups["runtime"], logStreamName=stream)
    sessions = _sessions(int(time.time() * 1000) - 2 * 3600 * 1000)
    for stream, events in sessions:
        logs.create_log_stream(logGroupName=groups["runtime"], logStreamName=stream)
        logs.put_log_events(logGroupName=groups["runtime"], logStreamName=stream,
                            logEvents=[{"timestamp": ts, "message": m} for ts, m in events])
    want = sorted(s for s, _ in sessions)
    return _poll(lambda: _stream_names(logs, groups["runtime"]), lambda n: n == want, timeout_s=60.0,
                 description="the runtime group lists exactly the seeded streams")


def _solve(logs, bac, iam, groups, runtime_name, role):
    """Replay the fixed call sequence; return the derived facts."""
    usage_group = groups["application"].replace("APPLICATION_LOGS", "USAGE_LOGS")
    counts = {}
    for key, group in (("runtime_streams", groups["runtime"]), ("app_streams", groups["application"]),
                       ("usage_streams", usage_group)):
        counts[key] = len(_stream_names(logs, group))
    names = []
    for page in bac.get_paginator("list_agent_runtimes").paginate():
        names.extend(r["agentRuntimeName"] for r in page.get("agentRuntimes", []))
    doc = iam.get_role_policy(RoleName=role, PolicyName=_READ_POLICY)["PolicyDocument"]
    deny = sorted(a for s in doc["Statement"] if s["Effect"] == "Deny"
                  for a in ([s["Action"]] if isinstance(s["Action"], str) else s["Action"]))
    answer = dict(counts, usage_group=usage_group, deny_actions=deny,
                  matching_runtimes=sum(1 for n in names if runtime_name in n))
    return answer


def _drop_groups(logs, groups):
    ok = True
    for name in groups.values():
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                print(f"could not delete {name}: {exc}", file=sys.stderr)
                ok = False
    return ok


def _drop_groups_net(logs, groups):
    """Teardown: a runtime group that will not delete raises into cleanup_detail."""
    if not _drop_groups(logs, groups):
        raise RuntimeError(f"runtime groups not fully deleted: {sorted(groups.values())!r}")


def _group_names(logs, pattern):
    out = []
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePattern=pattern):
        out.extend(g["logGroupName"] for g in page.get("logGroups", []))
    return out


def _stream_names(logs, group):
    names = []
    for page in logs.get_paginator("describe_log_streams").paginate(logGroupName=group):
        names.extend(s["logStreamName"] for s in page.get("logStreams", []))
    return sorted(names)


def _stream_events(logs, group, stream):
    out, token = [], None
    while True:
        kw = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        if token:
            kw["nextToken"] = token
        resp = logs.get_log_events(**kw)
        out.extend((e["timestamp"], e["message"]) for e in resp["events"])
        if resp.get("nextForwardToken") in (None, token):
            return out
        token = resp["nextForwardToken"]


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


def _error_of(fn):
    """(code, message) of the AWS error fn() raises; a success fails the check (for asserting an
    absence)."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
