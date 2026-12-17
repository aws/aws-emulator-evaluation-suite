"""nodejs-esm-named-import-of-undetectable-commonjs-export-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs-esm-named-import-of-undetectable-commonjs-export-rejected"
GROUP = "nodejs-runtime"
SERVICES = ["lambda"]

_RUNTIMES = ("nodejs22.x", "nodejs24.x")
_MEMORY_MB = 128
_HANDLER = """\
import opaque from 'cjs-opaque';

const failure = async (spec) => {
  try {
    await import(spec);
    return null;
  } catch (e) {
    return { name: e.name, message: e.message };
  }
};

export const handler = async () => {
  const ns = await import('cjs-opaque');
  return {
    opaqueKeys: Object.keys(ns).sort(),
    viaDefault: opaque.greet(),
    refused: await failure('./named-opaque.mjs'),
    control: await failure('./named-plain.mjs'),
    controlValue: (await import('./named-plain.mjs')).value,
    version: process.version,
  };
};
"""
_FILES = {
    "named-opaque.mjs": "import { greet } from 'cjs-opaque';\nexport const value = greet();\n",
    "named-plain.mjs": "import { greet } from 'cjs-plain';\nexport const value = greet();\n",
    # Assigned through a call, so the export names are invisible to static analysis.
    "node_modules/cjs-opaque/index.js": "module.exports = Object.assign({}, { greet: () => 'hi' });\n",
    "node_modules/cjs-opaque/package.json": json.dumps({"name": "cjs-opaque", "version": "1.0.0"}),
    "node_modules/cjs-plain/index.js": "exports.greet = () => 'hi';\n",
    "node_modules/cjs-plain/package.json": json.dumps({"name": "cjs-plain", "version": "1.0.0"}),
}
_MODULE, _EXPORT = "cjs-opaque", "greet"
_REFUSAL = (
    f"Named export '{_EXPORT}' not found. The requested module '{_MODULE}' is a CommonJS module,"
    " which may not support all module.exports as named exports.\n"
    "CommonJS modules can always be imported via the default export, for example using:\n\n"
    f"import pkg from '{_MODULE}';\nconst {{ {_EXPORT} }} = pkg;\n"
)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On nodejs22.x and nodejs24.x, a static named import of an export a CommonJS package assigns
    through a call is refused with a SyntaxError, while its default import and a plain one load.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/nodejs-handler.html
    """
    role_arn = _role(ctx)
    package = _zip({"index.mjs": _HANDLER, **_FILES})
    for runtime in _RUNTIMES:
        out = _invoke(ctx, _function(ctx, role_arn, runtime, package), runtime)
        assert out["version"].startswith(_major(runtime)), (
            f"{runtime}: process.version is {out['version']!r}")
        assert out["control"] is None, (
            f"{runtime}: the named import of a plain exports.greet failed: {out['control']!r}")
        assert out["controlValue"] == "hi", f"{runtime}: plain greet() gave {out['controlValue']!r}"
        assert out["viaDefault"] == "hi", f"{runtime}: default.greet() gave {out['viaDefault']!r}"
        assert "greet" not in out["opaqueKeys"], (
            f"{runtime}: the opaque package's namespace lists {out['opaqueKeys']!r}")
        assert out["refused"] is not None, (
            f"{runtime}: the named import of an undetectable export loaded")
        got = (out["refused"]["name"], out["refused"]["message"])
        assert got == ("SyntaxError", _REFUSAL), f"{runtime}: the import failed with {got!r}"


def _wait_s(ctx, floor_s: float, cap_s: float) -> float:
    """A wait bound under what the runner leaves the check, never below ``floor_s``."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 30.0))


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the resource's own ``not_found`` codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(2)


def _zip(files: dict) -> bytes:
    """A deployment package holding ``files`` (path -> text), each world-readable."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, text in sorted(files.items()):
            info = zipfile.ZipInfo(path, date_time=(2020, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, text.encode("utf-8"))
    return buf.getvalue()


def _role(ctx) -> str:
    """An execution role Lambda may assume, with no permissions: the functions need none."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-njs-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected shape for role {name!r}")
    return arn


def _gone(lam, name: str, budget_s: float) -> None:
    """Delete function ``name`` and wait until GetFunction reports it not found."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name} still readable {budget_s}s after its delete")
        time.sleep(1)


def _function(ctx, role_arn: str, runtime: str, package: bytes) -> str:
    """A function of ``runtime`` from ``package``, created once the new role is assumable, Active."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-njs-fn-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}", _wait_s(ctx, 10, 60)))
    args = {"FunctionName": name, "Runtime": runtime, "Handler": "index.handler",
            "Role": role_arn, "Code": {"ZipFile": package}, "Timeout": 20,
            "MemorySize": _MEMORY_MB, "Tags": {"sim2real": CHECK}}
    arn = None
    for attempt in range(10):
        try:
            arn = lam.create_function(**args)["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A role created moments ago is refused until IAM propagates it.
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert arn is not None, f"CreateFunction kept refusing the new execution role for {name!r}"
    ctx.on_cleanup(lambda n=name: _gone(lam, n, _wait_s(ctx, 10, 60)))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:lambda:{ctx.region}:{ctx.account}:function:{re.escape(name)}", arn), (
        f"CreateFunction returned a FunctionArn of unexpected shape for {name!r}")
    deadline = time.monotonic() + _wait_s(ctx, 30, 120)
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] in ("Active", "Failed"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name} still {conf['State']!r} at its deadline")
        time.sleep(1)
    assert conf["State"] == "Active", (
        f"{runtime} function ended {conf['State']!r}: {conf.get('StateReasonCode')!r}")
    assert conf["Runtime"] == runtime, f"function reports runtime {conf['Runtime']!r}"
    return name


def _invoke(ctx, name: str, runtime: str) -> dict:
    """One RequestResponse invoke: StatusCode 200, no function error, the JSON payload."""
    resp = ctx.client("lambda").invoke(FunctionName=name, InvocationType="RequestResponse",
                                       Payload=b"{}")
    body = resp["Payload"].read().decode("utf-8")
    assert resp["StatusCode"] == 200, f"{runtime}: Invoke StatusCode {resp['StatusCode']!r}"
    assert "FunctionError" not in resp, (
        f"{runtime}: the handler failed ({resp.get('FunctionError')!r}): {body[:250]!r}")
    assert resp["ExecutedVersion"] == "$LATEST", (
        f"{runtime}: ExecutedVersion {resp['ExecutedVersion']!r}, expected '$LATEST'")
    return json.loads(body)


def _major(runtime: str) -> str:
    return "v" + runtime[len("nodejs"):-len(".x")] + "."


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
