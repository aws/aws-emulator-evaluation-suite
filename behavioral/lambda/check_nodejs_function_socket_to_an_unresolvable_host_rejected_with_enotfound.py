"""nodejs-function-socket-to-an-unresolvable-host-rejected-with-enotfound."""
from __future__ import annotations

import io
import json
import time
import zipfile
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs-function-socket-to-an-unresolvable-host-rejected-with-enotfound"
GROUP = "runtime-network"
SERVICES = ["lambda"]

_TAGS = {"sim2real": "true"}
_TRUST = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]})
# Opens one outbound TCP connection to event.host:event.port and reports how it ended.
_PROBER = """
import net from 'node:net';
export const handler = async (event) => new Promise((resolve) => {
  const sock = net.connect({ host: event.host, port: event.port });
  sock.setTimeout(10000);
  sock.on('connect', () => {
    const out = { connected: true, remotePort: sock.remotePort };
    sock.destroy();
    resolve(out);
  });
  sock.on('timeout', () => { sock.destroy(); resolve({ connected: false, code: 'ETIMEDOUT' }); });
  sock.on('error', (err) => resolve({ connected: false, code: err.code || String(err) }));
});
"""
_TARGET = "exports.handler = async () => ({ statusCode: 200, body: 'target' });\n"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises, unless the resource is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=180.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _zip(name, source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, source)
    return buf.getvalue()


def _role(ctx):
    """An execution role with no policy: the functions write no logs, so no log group outlives them."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-sock-")[:64]
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                          Tags=[{"Key": "sim2real", "Value": "true"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _function(ctx, role_arn, runtime, filename, source, handler):
    """Create a function, retrying only while the new role is not yet assumable; wait Active."""
    lam, logs = ctx.client("lambda"), ctx.client("logs")
    name = ctx.unique_name("sim2real-behav-sock-fn-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    code = {"ZipFile": _zip(filename, source)}
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime=runtime, Role=role_arn, Handler=handler,
                                Code=code, Timeout=30, Tags=_TAGS)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"] or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _probe(ctx, prober, host, port):
    """Invoke the prober against host:port; return its JSON answer."""
    out = ctx.client("lambda").invoke(FunctionName=prober,
                                      Payload=json.dumps({"host": host, "port": port}).encode())
    payload = out["Payload"].read()
    assert "FunctionError" not in out, f"the prober raised: {payload[:300]!r}"
    return json.loads(payload)


def _target_address(ctx, role_arn):
    """A function URL (AWS_IAM) as the published host and port a socket can dial."""
    lam = ctx.client("lambda")
    target = _function(ctx, role_arn, "nodejs22.x", "index.js", _TARGET, "index.handler")
    url = lam.create_function_url_config(FunctionName=target, AuthType="AWS_IAM")["FunctionUrl"]
    parts = urlsplit(url)
    assert parts.scheme == "https" and parts.hostname, f"the function URL is not https: {url!r}"
    return parts.hostname, parts.port or 443


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Node.js function's node:net socket to a name under the reserved .invalid domain fails
    with ENOTFOUND, while the same socket to a function URL's published host connects."""
    role_arn = _role(ctx)
    host, port = _target_address(ctx, role_arn)
    prober = _function(ctx, role_arn, "nodejs22.x", "index.mjs", _PROBER, "index.handler")

    control = _probe(ctx, prober, host, port)
    assert control.get("connected") is True, f"the control socket did not connect: {control!r}"

    nowhere = f"{ctx.unique_name('nohost-').lower()}.invalid"
    got = _probe(ctx, prober, nowhere, port)
    assert got == {"connected": False, "code": "ENOTFOUND"}, (
        f"a socket to an unresolvable name ended {got!r}, expected ENOTFOUND"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
