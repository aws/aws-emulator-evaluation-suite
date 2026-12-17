"""layer-from-s3-with-6000-files-is-served-whole-under-opt."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import random
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-from-s3-with-6000-files-is-served-whole-under-opt"
GROUP = "layers"
SERVICES = ["lambda"]

_PKG = "wide-pkg"
_FILES = 6000
_SMALL_BYTES = 17_000
_BLOB_BYTES = 8 * 1024 * 1024
_VALUE = "resolved-from-the-layer"
_RID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

_HANDLER = """\
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const wide = require("%s");

const ROOT = "/opt/nodejs/node_modules";

function walk(dir, rels) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full, rels);
    } else {
      rels.push(path.relative(ROOT, full));
    }
  }
  return rels;
}

const sha = (file) => crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");

exports.handler = async () => {
  const rels = walk(ROOT, []).sort();
  const tree = crypto.createHash("sha256");
  let bytes = 0;
  for (const rel of rels) {
    const body = fs.readFileSync(path.join(ROOT, rel));
    bytes += body.length;
    tree.update(`${rel}\\t${crypto.createHash("sha256").update(body).digest("hex")}\\n`);
  }
  return {
    value: wide.value,
    files: rels.length,
    bytes,
    tree: tree.digest("hex"),
    blob: { size: fs.statSync("/opt/nodejs/blob.bin").size, sha: sha("/opt/nodejs/blob.bin") },
  };
};
""" % _PKG

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 2, interval_s: float = 1.0,
                    budget_s: float = 20.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise if not."""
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
                raise AssertionError(f"log group {name!r} still present after {budget_s}s")
            time.sleep(interval_s)


def _small(i: int) -> bytes:
    """The ``i``-th small file: a numbered, compressible text body of a fixed size."""
    head = f"file {i:05d}\n".encode()
    return (head + b"abcdefghij" * (_SMALL_BYTES // 10))[:_SMALL_BYTES]


def _layer_zip() -> tuple[bytes, dict[str, bytes], bytes]:
    """The layer archive, its node_modules files by relative path, and the incompressible blob."""
    module = {
        f"{_PKG}/package.json": json.dumps({"name": _PKG, "version": "1.0.0",
                                            "main": "index.js"}).encode(),
        f"{_PKG}/index.js": f"module.exports = {{ value: {json.dumps(_VALUE)} }};\n".encode(),
    }
    for i in range(_FILES - len(module)):
        module[f"{_PKG}/data/{i // 100:02d}/{i:05d}.txt"] = _small(i)
    blob = random.Random(7919).randbytes(_BLOB_BYTES)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel, body in module.items():
            zf.writestr(f"nodejs/node_modules/{rel}", body)
        zf.writestr("nodejs/blob.bin", blob, compress_type=zipfile.ZIP_STORED)
    return buf.getvalue(), module, blob


def _tree_digest(module: dict[str, bytes]) -> str:
    """SHA-256 over one ``<path>\\t<sha256 of content>`` line per file, in sorted path order."""
    tree = hashlib.sha256()
    for rel in sorted(module):
        tree.update(f"{rel}\t{hashlib.sha256(module[rel]).hexdigest()}\n".encode())
    return tree.hexdigest()


def _code_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.js", _HANDLER)
    return buf.getvalue()


def _create_function(ctx, lam, name: str, role_arn: str, layer_arn: str) -> None:
    """CreateFunction, retrying only while the new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="nodejs22.x", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _code_zip()}, Layers=[layer_arn],
                Timeout=60, MemorySize=512, Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9 or (ctx.time_left() or 900.0) < 60:
                raise
            time.sleep(min(2 ** attempt, 8))  # IAM propagation exposes no condition to poll


def _await_report(logs, group: str, rid: str, budget_s: float) -> None:
    """Poll until the invocation's REPORT line is stored, so no log flush trails the teardown."""
    deadline = time.monotonic() + budget_s
    while True:
        groups = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in groups) and logs.filter_log_events(
            logGroupName=group, filterPattern=f'"REPORT RequestId: {rid}"'
        )["events"]:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"no REPORT line for the invocation in {group!r} in {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A layer published from S3 with 6,000 files under nodejs/node_modules and an 8 MiB stored
    blob is served whole under /opt: the module resolves and every file and byte is there.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-widelayer-")
    group = f"/aws/lambda/{name}"

    archive, module, blob = _layer_zip()
    sha_b64 = base64.b64encode(hashlib.sha256(archive).digest()).decode()

    bucket_args = {"Bucket": name}
    if ctx.region != "us-east-1":
        bucket_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**bucket_args)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=name, Key="layer.zip", Body=archive)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=name, Key="layer.zip"),
                             "NoSuchBucket"))

    layer = lam.publish_layer_version(
        LayerName=name, Description="wide node_modules tree",
        Content={"S3Bucket": name, "S3Key": "layer.zip"}, CompatibleRuntimes=["nodejs22.x"],
    )
    version = layer["Version"]
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_layer_version(LayerName=name, VersionNumber=version),
        "ResourceNotFoundException",
    ))
    layer_arn_re = rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:layer:{name}"
    assert re.fullmatch(layer_arn_re, layer["LayerArn"]), (
        f"LayerArn has shape {layer['LayerArn'].split(':')[2:4]!r}, expected a layer of {name!r}"
    )
    assert version == 1, f"the first version of a new layer is {version!r}, expected 1"
    assert layer["LayerVersionArn"] == f"{layer['LayerArn']}:1", (
        "LayerVersionArn is not the LayerArn with version 1"
    )
    assert layer["Content"]["CodeSize"] == len(archive), (
        f"layer CodeSize {layer['Content']['CodeSize']!r}, uploaded {len(archive)} bytes"
    )
    assert layer["Content"]["CodeSha256"] == sha_b64, (
        f"layer CodeSha256 {layer['Content']['CodeSha256']!r}, expected {sha_b64!r}"
    )
    read = lam.get_layer_version(LayerName=name, VersionNumber=1)
    read_back = (read["Content"]["CodeSha256"], read["CompatibleRuntimes"])
    assert read_back == (sha_b64, ["nodejs22.x"]), (
        f"GetLayerVersion read back {read['Content']['CodeSha256']!r} "
        f"for runtimes {read['CompatibleRuntimes']!r}"
    )

    role = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{name}", role["Arn"]), (
        f"CreateRole returned an Arn of shape {role['Arn'].split(':')[2:5]!r}"
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="write-own-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": [
                f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}",
                f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*",
            ],
        }],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="write-own-logs"), "NoSuchEntity"
    ))

    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _create_function(ctx, lam, name, role["Arn"], layer["LayerVersionArn"])
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )
    attached = lam.get_function(FunctionName=name)["Configuration"]["Layers"]
    sizes = [a["CodeSize"] for a in attached]
    assert [(a["Arn"], a["CodeSize"]) for a in attached] == [
        (layer["LayerVersionArn"], len(archive))
    ], f"the function lists {len(attached)} layer(s) with sizes {sizes!r}"

    resp = lam.invoke(FunctionName=name, Payload=b"{}")
    out = json.loads(resp["Payload"].read())
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke answered {resp['StatusCode']!r} {resp.get('FunctionError')!r}: {out!r}"
    )
    assert out["value"] == _VALUE, f"the layer module resolved to {out['value']!r}"
    assert out["files"] == _FILES, f"/opt/nodejs/node_modules holds {out['files']!r} files"
    want_bytes = sum(len(b) for b in module.values())
    assert out["bytes"] == want_bytes, (
        f"/opt/nodejs/node_modules holds {out['bytes']!r} bytes, expected {want_bytes}"
    )
    assert out["tree"] == _tree_digest(module), (
        "the paths or contents under /opt/nodejs/node_modules differ from the published layer"
    )
    assert out["blob"] == {"size": _BLOB_BYTES, "sha": hashlib.sha256(blob).hexdigest()}, (
        f"/opt/nodejs/blob.bin read as {out['blob']!r}"
    )

    rid = resp["ResponseMetadata"]["RequestId"]
    assert _RID.fullmatch(rid), f"Invoke returned a request id of length {len(rid)}, not a UUID"
    _await_report(logs, group, rid, max(30.0, min(120.0, (ctx.time_left() or 900.0) - 60)))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
