"""nodejs-esm-await-import-of-builtins-and-fetch-classes-on-22-and-24."""

from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs-esm-await-import-of-builtins-and-fetch-classes-on-22-and-24"
GROUP = "nodejs-runtime"
SERVICES = ["lambda"]

_HANDLER = r"""
const PROBES = {
  'node:process': (m) => typeof m.default.cwd,
  'node:http2': (m) => typeof m.connect,
  'node:module': (m) => typeof m.createRequire,
  'node:async_hooks': (m) => typeof m.AsyncLocalStorage,
};

export const handler = async () => {
  const imported = {};
  for (const [spec, probe] of Object.entries(PROBES)) {
    try {
      imported[spec] = probe(await import(spec));
    } catch (err) {
      imported[spec] = 'failed: ' + String(err);
    }
  }
  const hdrs = new Headers({ 'x-probe': 'seven' });
  const req = new Request('https://example.com/item', { method: 'PUT', headers: hdrs });
  const res = new Response('body-text', { status: 201 });
  return {
    imported,
    kinds: { Request: typeof Request, Headers: typeof Headers, Response: typeof Response },
    header: hdrs.get('x-probe'),
    method: req.method,
    status: res.status,
    text: await res.text(),
    versionKeys: Object.keys(process.versions),
    node: process.versions.node,
  };
};
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_UNASSUMABLE = "The role defined for the function cannot be assumed by Lambda."
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own ``not_found`` codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 5, interval_s: float = 2.0,
                    budget_s: float = 20.0) -> None:
    """Delete log group ``name`` until ``reads`` reads in a row find it absent; raise otherwise."""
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
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(interval_s)


def _has_report(logs, group: str, rid: str) -> bool:
    """Whether ``group`` holds the REPORT line of request ``rid``; an absent group holds none."""
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"REPORT RequestId: {rid}"')
        return any(page["events"] for page in pages)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return False


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.mjs", source)
    return buf.getvalue()


def _role(ctx, names: list[str]) -> str:
    """An execution role whose inline policy writes only the given functions' log groups."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-esm-role-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    groups = [f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{n}:*"
              for n in names]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": groups,
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="write-own-logs",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="write-own-logs"),
        "NoSuchEntity"))
    return arn


def _create(ctx, lam, logs, name: str, runtime: str, role: str) -> None:
    """Create ``name`` (retrying while the new role propagates) and wait until it is Active."""
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime=runtime, Handler="index.handler",
                                Role=role, Code={"ZipFile": _package(_HANDLER)},
                                MemorySize=256, Timeout=30, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Message") != _UNASSUMABLE or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 300) - 120))
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        assert cfg["State"] != "Failed", f"{name} became Failed: {cfg.get('StateReason')!r}"
        if cfg["State"] == "Active":
            assert cfg["Runtime"] == runtime, f"{name} reads back runtime {cfg['Runtime']!r}"
            return
        assert time.monotonic() < deadline, f"{name} still {cfg['State']!r}, never Active"
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An ES module handler on nodejs22.x and nodejs24.x can await import() of node:process,
    node:http2, node:module and node:async_hooks, has working Request, Headers and Response
    classes, and reports a process.versions with v8, uv and openssl beside the runtime's node.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/nodejs-handler.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    runtimes = {"nodejs22.x": "22", "nodejs24.x": "24"}
    names = {rt: ctx.unique_name("sim2real-esm-fn-") for rt in runtimes}
    role = _role(ctx, list(names.values()))
    for rt, name in names.items():
        _create(ctx, lam, logs, name, rt, role)

    for rt, major in runtimes.items():
        name = names[rt]
        resp = lam.invoke(FunctionName=name, InvocationType="RequestResponse", Payload=b"{}")
        raw = resp["Payload"].read()
        assert resp["StatusCode"] == 200, f"{rt}: StatusCode {resp['StatusCode']!r}, expected 200"
        assert "FunctionError" not in resp, (
            f"{rt}: FunctionError {resp.get('FunctionError')!r}, payload {raw[:500]!r}")
        body = json.loads(raw)

        expected_kinds = {"node:process": "function", "node:http2": "function",
                          "node:module": "function", "node:async_hooks": "function"}
        assert body["imported"] == expected_kinds, f"{rt}: dynamic imports gave {body['imported']!r}"
        assert body["kinds"] == {"Request": "function", "Headers": "function",
                                 "Response": "function"}, f"{rt}: globals {body['kinds']!r}"
        assert (body["header"], body["method"], body["status"], body["text"]) == (
            "seven", "PUT", 201, "body-text"), f"{rt}: fetch classes answered {body!r}"

        keys = body["versionKeys"]
        assert {"node", "v8", "uv", "openssl"} <= set(keys), (
            f"{rt}: process.versions keys {keys!r} lack one of node, v8, uv, openssl")
        assert body["node"].split(".")[0] == major, (
            f"{rt}: process.versions.node is {body['node']!r}, expected major {major}")

        # The run completed in the function's own log group too: its REPORT line is written.
        rid = resp["ResponseMetadata"]["RequestId"]
        assert _UUID.fullmatch(rid), f"{rt}: Invoke request id {rid!r} is not a UUID"
        group = f"/aws/lambda/{name}"
        deadline = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 300) - 90))
        while not _has_report(logs, group, rid):
            assert time.monotonic() < deadline, f"{rt}: no REPORT for request {rid} in {group}"
            time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
