"""nodejs22-and-24-commonjs-core-modules-sign-and-verify."""
from __future__ import annotations

import base64
import io
import json
import time
import uuid
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from behavioral_harness import tags

CHECK = "nodejs22-and-24-commonjs-core-modules-sign-and-verify"
GROUP = "nodejs-environment"
SERVICES = ["lambda"]

_SOURCE = """\
'use strict';
const http = require('http');
const crypto = require('crypto');

exports.handler = async (event) => {
  const data = Buffer.from(event.message, 'utf8');
  const altered = Buffer.concat([data, Buffer.from('.')]);
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsaSig = crypto.sign('sha256', data, rsa.privateKey);
  const ed = crypto.generateKeyPairSync('ed25519');
  const edSig = crypto.sign(null, data, ed.privateKey);
  const word = Buffer.alloc(4);
  word.writeInt32BE(-2);
  const usage = process.cpuUsage();
  return {
    version: process.version,
    require_type: typeof require,
    module_exports_type: typeof module.exports,
    global_type: typeof global,
    global_is_global_this: global === globalThis,
    pid_type: typeof process.pid,
    pid_positive_integer: Number.isInteger(process.pid) && process.pid > 0,
    cpu_user_type: typeof usage.user,
    cpu_system_type: typeof usage.system,
    cpu_user: usage.user,
    cpu_system: usage.system,
    methods_has_get: http.METHODS.includes('GET'),
    methods_has_patch: http.METHODS.includes('PATCH'),
    word_hex: word.toString('hex'),
    word_read: word.readInt32BE(0),
    rsa_verifies: crypto.verify('sha256', data, rsa.publicKey, rsaSig),
    rsa_altered_verifies: crypto.verify('sha256', altered, rsa.publicKey, rsaSig),
    ed_verifies: crypto.verify(null, data, ed.publicKey, edSig),
    ed_altered_verifies: crypto.verify(null, altered, ed.publicKey, edSig),
    rsa_public_pem: rsa.publicKey.export({ type: 'spki', format: 'pem' }),
    rsa_signature: rsaSig.toString('base64'),
    ed_public_der: ed.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    ed_signature: edSig.toString('base64'),
  };
};
"""

_RUNTIMES = {"nodejs22.x": "v22.", "nodejs24.x": "v24."}


def _teardown(undo, *gone_codes):
    """Cleanup that runs ``undo()``; only the listed not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _reap_log_group(logs, name, *, clean_reads=3, pause_s=2.0, budget_s=150.0):
    """Delete ``name`` until it reads absent ``clean_reads`` times in a row; raise past budget."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < clean_reads:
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
        if clean < clean_reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(pause_s)


def _await_reports(logs, group: str, request_ids: list, budget_s: float = 120.0) -> None:
    """Wait until each request's REPORT line is in ``group``, so no buffered write lands later."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = set()
        try:
            for page in logs.get_paginator("filter_log_events").paginate(
                    logGroupName=group, filterPattern='"REPORT RequestId"'):
                for event in page["events"]:
                    text = event["message"]
                    seen.update(r for r in request_ids if f"REPORT RequestId: {r}" in text)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if seen >= set(request_ids):
            return
        if time.monotonic() > deadline:
            missing = len(set(request_ids) - seen)
            raise AssertionError(f"{missing} REPORT line(s) never reached {group!r}")
        time.sleep(2.0)


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.js", source)
    return buf.getvalue()


def _execution_role(ctx, stem: str) -> str:
    """A role Lambda assumes, allowed to write only its own functions' log groups."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-nodecore-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    groups = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{stem}*"
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": [groups, f"{groups}:*"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="own-logs", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="own-logs"), "NoSuchEntity"))
    return arn


def _until_active(lam, fn: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn)
        if cfg["State"] == "Failed":
            raise AssertionError(f"{fn} reached Failed: {cfg.get('StateReason')!r}")
        if cfg["State"] == "Active" and cfg.get("LastUpdateStatus") in (None, "Successful"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{fn} not Active within {budget_s}s: {cfg['State']!r}")
        time.sleep(1.0)


def _deploy(ctx, lam, logs, role_arn: str, fn: str, runtime: str) -> list:
    """CreateFunction, retried while the new role propagates; returns its request-id list."""
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime=runtime, Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _package(_SOURCE)}, MemorySize=512, Timeout=30,
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A just-created role is not assumable until IAM propagates; nothing to poll for it.
            if "cannot be assumed" not in str(exc) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    request_ids: list[str] = []
    ctx.on_cleanup(lambda: _await_reports(logs, f"/aws/lambda/{fn}", request_ids))
    _until_active(lam, fn, max(30.0, min(180.0, (ctx.time_left() or 900.0) - 60)))
    return request_ids


def _verify_rsa(pem: str, signature_b64: str, message: bytes) -> bool:
    key = serialization.load_pem_public_key(pem.encode())
    try:
        key.verify(base64.b64decode(signature_b64), message, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        return False
    return True


def _verify_ed25519(der_b64: str, signature_b64: str, message: bytes) -> bool:
    key = serialization.load_der_public_key(base64.b64decode(der_b64))
    try:
        key.verify(base64.b64decode(signature_b64), message)
    except InvalidSignature:
        return False
    return True


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A CommonJS handler on nodejs22.x and nodejs24.x sees Node's globals, process, http, Buffer
    and crypto: its RSA and Ed25519 signatures verify in Node and independently outside it.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-nodejs.html
    """
    lam = ctx.client("lambda", config=Config(read_timeout=90, retries={"total_max_attempts": 1}))
    logs = ctx.client("logs")
    stem = ctx.unique_name("sim2real-nodecore-")
    role_arn = _execution_role(ctx, stem)

    for runtime, version_prefix in _RUNTIMES.items():
        fn = f"{stem}-{runtime.replace('.', '')}"
        request_ids = _deploy(ctx, lam, logs, role_arn, fn, runtime)
        message = f"signed payload {uuid.uuid4()}"
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"message": message}).encode())
        request_ids.append(resp["ResponseMetadata"]["RequestId"])
        raw = resp["Payload"].read()
        assert resp["StatusCode"] == 200, f"{runtime}: StatusCode {resp['StatusCode']!r}"
        assert "FunctionError" not in resp, (
            f"{runtime}: FunctionError {resp.get('FunctionError')!r}: {raw[:400]!r}")
        out = json.loads(raw)

        assert out["version"].startswith(version_prefix), (
            f"{runtime}: process.version {out['version']!r}, expected {version_prefix}*")
        assert (out["require_type"], out["module_exports_type"]) == ("function", "object"), (
            f"{runtime}: CommonJS scope gave require/module.exports types "
            f"{out['require_type']!r}/{out['module_exports_type']!r}")
        assert (out["global_type"], out["global_is_global_this"]) == ("object", True), (
            f"{runtime}: typeof global {out['global_type']!r}, global===globalThis "
            f"{out['global_is_global_this']!r}")
        assert (out["pid_type"], out["pid_positive_integer"]) == ("number", True), (
            f"{runtime}: process.pid type {out['pid_type']!r}, positive integer "
            f"{out['pid_positive_integer']!r}")
        assert (out["cpu_user_type"], out["cpu_system_type"]) == ("number", "number"), (
            f"{runtime}: cpuUsage types {out['cpu_user_type']!r}/{out['cpu_system_type']!r}")
        assert isinstance(out["cpu_user"], int) and out["cpu_user"] > 0, (
            f"{runtime}: cpuUsage().user after key generation was {out['cpu_user']!r}")
        assert isinstance(out["cpu_system"], int) and out["cpu_system"] >= 0, (
            f"{runtime}: cpuUsage().system was {out['cpu_system']!r}")
        assert (out["methods_has_get"], out["methods_has_patch"]) == (True, True), (
            f"{runtime}: http.METHODS GET/PATCH membership "
            f"{out['methods_has_get']!r}/{out['methods_has_patch']!r}")
        want_hex = (-2 & 0xFFFFFFFF).to_bytes(4, "big").hex()
        assert (out["word_hex"], out["word_read"]) == (want_hex, -2), (
            f"{runtime}: writeInt32BE(-2) gave bytes {out['word_hex']!r} read back as "
            f"{out['word_read']!r}, expected {want_hex!r} and -2")
        assert (out["rsa_verifies"], out["rsa_altered_verifies"]) == (True, False), (
            f"{runtime}: crypto.verify RSA original/altered "
            f"{out['rsa_verifies']!r}/{out['rsa_altered_verifies']!r}, expected True/False")
        assert (out["ed_verifies"], out["ed_altered_verifies"]) == (True, False), (
            f"{runtime}: crypto.verify Ed25519 original/altered "
            f"{out['ed_verifies']!r}/{out['ed_altered_verifies']!r}, expected True/False")

        signed = message.encode()
        assert _verify_rsa(out["rsa_public_pem"], out["rsa_signature"], signed), (
            f"{runtime}: the RSA-SHA256 signature does not verify outside Node")
        assert not _verify_rsa(out["rsa_public_pem"], out["rsa_signature"], signed + b"."), (
            f"{runtime}: the RSA-SHA256 signature also verifies an altered message")
        assert _verify_ed25519(out["ed_public_der"], out["ed_signature"], signed), (
            f"{runtime}: the Ed25519 signature does not verify outside Node")
        assert not _verify_ed25519(out["ed_public_der"], out["ed_signature"], signed + b"."), (
            f"{runtime}: the Ed25519 signature also verifies an altered message")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
