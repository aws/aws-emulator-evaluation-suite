"""each-function-log-stream-holds-one-execution-environment."""
from __future__ import annotations

import io
import json
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "each-function-log-stream-holds-one-execution-environment"
GROUP = "logs"
SERVICES = ["lambda", "logs"]

# Each execution environment mints its own token once, at init, and stamps every line with it.
_HANDLER = '''
import time
import uuid

ENVIRONMENT = uuid.uuid4().hex


def handler(event, context):
    time.sleep(event["hold"])
    print("envmark " + ENVIRONMENT + " seq=" + str(event["seq"]))
    return {"env": ENVIRONMENT, "stream": context.log_stream_name, "seq": event["seq"]}
'''

_PARALLEL = 6
_SEQUENTIAL = 3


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out.
    """
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _remove_role(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _create_function(lam, name: str, role_arn: str) -> None:
    """CreateFunction, retried (bounded, backed off) while Lambda cannot yet assume the new role."""
    pause = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=30, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)


def _invoke(lam, name: str, seq: int, hold: int) -> dict:
    resp = lam.invoke(FunctionName=name, Payload=json.dumps({"seq": seq, "hold": hold}))
    assert "FunctionError" not in resp, f"invocation {seq} failed: {resp['Payload'].read()!r}"
    body = json.loads(resp["Payload"].read())
    body["request_id"] = resp["ResponseMetadata"]["RequestId"]
    return body


def _lines_by_stream(logs, group: str, want: int, request_ids: set[str],
                     budget_s: float = 150.0) -> tuple[dict, dict]:
    """``({seq: (stream, env)}, {request_id: stream})`` once every marker and REPORT line is in."""
    deadline = time.monotonic() + budget_s
    while True:
        marks: dict[int, list] = {}
        reports: dict[str, list] = {}
        for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
            for ev in page["events"]:
                text = ev["message"].strip()
                if text.startswith("envmark "):
                    _, env, seq = text.split(" ")
                    marks.setdefault(int(seq.split("=")[1]), []).append((ev["logStreamName"], env))
                elif text.startswith("REPORT RequestId: "):
                    rid = text.split()[2]
                    reports.setdefault(rid, []).append(ev["logStreamName"])
        if len(marks) >= want and request_ids <= set(reports):
            return marks, reports
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s}s the group holds {len(marks)} of {want} marker lines and "
                f"{len(request_ids & set(reports))} of {len(request_ids)} REPORT lines"
            )
        time.sleep(3)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Every log stream of a function holds the output of exactly one execution environment, and
    each environment writes to exactly one stream, the one its context names, under concurrent
    and back-to-back invocations alike; each invocation's REPORT line lands in that same stream.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-envstream-")
    group = f"/aws/lambda/{name}"

    role = ctx.unique_name("sim2real-xsvc-envstream-")
    policy = "write-own-logs"
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, role, policy))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*",
        }],
    }))

    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _create_function(lam, name, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    with ThreadPoolExecutor(max_workers=_PARALLEL) as pool:
        answers = list(pool.map(lambda s: _invoke(lam, name, s, 3), range(_PARALLEL)))
    for seq in range(_PARALLEL, _PARALLEL + _SEQUENTIAL):
        answers.append(_invoke(lam, name, seq, 0))
    total = _PARALLEL + _SEQUENTIAL
    assert sorted(a["seq"] for a in answers) == list(range(total)), (
        f"invocations answered seqs {sorted(a['seq'] for a in answers)!r}"
    )

    request_ids = {a["request_id"] for a in answers}
    marks, reports = _lines_by_stream(logs, group, total, request_ids)

    for a in answers:
        seen = marks.get(a["seq"], [])
        assert len(seen) == 1, f"invocation {a['seq']} has {len(seen)} marker line(s), expected 1"
        stream, env = seen[0]
        assert env == a["env"], f"invocation {a['seq']}'s line carries another environment's token"
        assert stream == a["stream"], (
            f"invocation {a['seq']}'s line is in a different stream than its context named"
        )
        report_streams = reports[a["request_id"]]
        assert report_streams == [stream], (
            f"invocation {a['seq']}'s REPORT line is in {len(report_streams)} stream(s), "
            f"matching its marker's stream: {report_streams == [stream]}"
        )

    envs_per_stream: dict[str, set] = {}
    streams_per_env: dict[str, set] = {}
    for seen in marks.values():
        for stream, env in seen:
            envs_per_stream.setdefault(stream, set()).add(env)
            streams_per_env.setdefault(env, set()).add(stream)
    mixed = [len(e) for e in envs_per_stream.values() if len(e) != 1]
    assert not mixed, f"{len(mixed)} log stream(s) hold lines from several environments: {mixed!r}"
    split = [len(s) for s in streams_per_env.values() if len(s) != 1]
    assert not split, f"{len(split)} environment(s) wrote into several log streams: {split!r}"
    assert len(envs_per_stream) == len(streams_per_env) >= 1, (
        f"{len(envs_per_stream)} stream(s) against {len(streams_per_env)} environment(s)"
    )

    listed = set()
    for page in logs.get_paginator("describe_log_streams").paginate(logGroupName=group):
        listed.update(s["logStreamName"] for s in page["logStreams"])
    assert set(envs_per_stream) <= listed, (
        f"{len(set(envs_per_stream) - listed)} stream(s) holding lines are not described by the group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
