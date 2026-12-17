"""java21-function-from-bare-24-mib-jar-runs-handler-class."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import struct
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "java21-function-from-bare-24-mib-jar-runs-handler-class"
GROUP = "deployment-packages"
SERVICES = ["lambda"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_LOGS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_MIB = 1024 * 1024
_CLASS = "demo/EchoHandler"
_SUFFIX = "@jar"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 6, interval_s: float = 5.0,
                    budget_s: float = 300.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _budget(ctx, want_s: float, floor_s: float = 20.0) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(floor_s, min(want_s, left - 60.0))


def _handler_class() -> bytes:
    """Class file bytes for ``public String handleRequest(Map in)`` returning in.get("token")+"@jar"."""
    pool: list[bytes] = []

    def utf8(text: str) -> int:
        raw = text.encode()
        pool.append(b"\x01" + struct.pack(">H", len(raw)) + raw)
        return len(pool)

    def ref(tag: int, *indexes: int) -> int:
        pool.append(bytes([tag]) + b"".join(struct.pack(">H", i) for i in indexes))
        return len(pool)

    def klass(name: str) -> int:
        return ref(7, utf8(name))

    def member(tag: int, owner: int, name: str, desc: str) -> int:
        return ref(tag, owner, ref(12, utf8(name), utf8(desc)))

    this = klass(_CLASS)
    obj = klass("java/lang/Object")
    string = klass("java/lang/String")
    obj_init = member(10, obj, "<init>", "()V")
    map_get = member(11, klass("java/util/Map"), "get", "(Ljava/lang/Object;)Ljava/lang/Object;")
    value_of = member(10, string, "valueOf", "(Ljava/lang/Object;)Ljava/lang/String;")
    concat = member(10, string, "concat", "(Ljava/lang/String;)Ljava/lang/String;")
    token = ref(8, utf8("token"))
    suffix = ref(8, utf8(_SUFFIX))
    code_attr = utf8("Code")
    init_name, init_desc = utf8("<init>"), utf8("()V")
    run_name, run_desc = utf8("handleRequest"), utf8("(Ljava/util/Map;)Ljava/lang/String;")
    assert max(token, suffix) < 256, "ldc operands must fit one byte"

    def method(name: int, desc: int, stack: int, local: int, code: bytes) -> bytes:
        body = struct.pack(">HHI", stack, local, len(code)) + code + struct.pack(">HH", 0, 0)
        return (struct.pack(">HHHH", 0x0001, name, desc, 1)
                + struct.pack(">HI", code_attr, len(body)) + body)

    init = b"\x2a" + b"\xb7" + struct.pack(">H", obj_init) + b"\xb1"
    handle = (b"\x2b" + b"\x12" + bytes([token])
              + b"\xb9" + struct.pack(">H", map_get) + b"\x02\x00"
              + b"\xb8" + struct.pack(">H", value_of)
              + b"\x12" + bytes([suffix])
              + b"\xb6" + struct.pack(">H", concat)
              + b"\xb0")
    return (b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 65, len(pool) + 1) + b"".join(pool)
            + struct.pack(">HHHHH", 0x0021, this, obj, 0, 0)
            + struct.pack(">H", 2)
            + method(init_name, init_desc, 1, 1, init)
            + method(run_name, run_desc, 2, 2, handle)
            + struct.pack(">H", 0))


def _jar() -> bytes:
    """A 24 MiB jar: manifest, the handler class and a stored resource deflate cannot shrink."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as jar:
        jar.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n\r\n",
                     compress_type=zipfile.ZIP_DEFLATED)
        jar.writestr(f"{_CLASS}.class", _handler_class(), compress_type=zipfile.ZIP_DEFLATED)
        jar.writestr("demo/resource.bin",
                     hashlib.shake_256(b"jar-resource").digest(24 * _MIB - 64 * 1024),
                     compress_type=zipfile.ZIP_STORED)
    return buf.getvalue()


def _exec_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-jar21-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:role/" + re.escape(name), arn), (
        f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    )
    iam.attach_role_policy(RoleName=name, PolicyArn=_LOGS_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_LOGS_POLICY), "NoSuchEntity"
    ))
    return arn


def _create_function(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _wait_active(ctx, lam, name: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 240.0)
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get("State") == "Active":
            return cfg
        if cfg.get("State") == "Failed":
            raise AssertionError(f"function went to Failed: {cfg.get('StateReasonCode')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"function never reached Active; last State {cfg.get('State')!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A java21 function whose Code.ZipFile is a 24 MiB jar becomes Active with the jar's size and
    SHA-256, and Invoke runs the handler class from that jar.
    """
    lam = ctx.client("lambda", config=Config(read_timeout=600, connect_timeout=60))
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    role_arn = _exec_role(ctx, iam)
    jar = _jar()
    assert 24 * _MIB - 128 * 1024 < len(jar) < 24 * _MIB + 128 * 1024, f"jar is {len(jar)} bytes"
    fn = ctx.unique_name("sim2real-jar21-")

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    created = _create_function(
        lam, FunctionName=fn, Runtime="java21", Role=role_arn,
        Handler=f"{_CLASS.replace('/', '.')}::handleRequest", Code={"ZipFile": jar},
        Timeout=30, MemorySize=512, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    assert created["ResponseMetadata"]["HTTPStatusCode"] == 201, (
        f"CreateFunction answered HTTP {created['ResponseMetadata']['HTTPStatusCode']}"
    )
    assert re.fullmatch(r"arn:aws[a-z-]*:lambda:[a-z0-9-]+:\d{12}:function:" + re.escape(fn),
                        created["FunctionArn"]), (
        f"CreateFunction returned an ARN of unexpected shape: {created['FunctionArn']!r}"
    )
    _wait_active(ctx, lam, fn)

    cfg = lam.get_function(FunctionName=fn)["Configuration"]
    sha_b64 = base64.b64encode(hashlib.sha256(jar).digest()).decode()
    assert (cfg["Runtime"], cfg["PackageType"]) == ("java21", "Zip"), (
        f"GetFunction reports Runtime {cfg['Runtime']!r} PackageType {cfg['PackageType']!r}"
    )
    assert (cfg["CodeSize"], cfg["CodeSha256"]) == (len(jar), sha_b64), (
        f"GetFunction reports CodeSize {cfg['CodeSize']!r} CodeSha256 {cfg['CodeSha256']!r}; "
        f"uploaded {len(jar)} bytes hashing to {sha_b64!r}"
    )

    token = ctx.unique_name("t")
    out = lam.invoke(FunctionName=fn, Payload=json.dumps({"token": token}).encode())
    payload = out["Payload"].read()
    assert out["StatusCode"] == 200, f"Invoke StatusCode {out['StatusCode']!r}"
    assert "FunctionError" not in out, (
        f"handler failed ({out.get('FunctionError')!r}): {payload[:300]!r}"
    )
    assert json.loads(payload) == token + _SUFFIX, (
        f"handler returned {payload[:300]!r}, expected the JSON string {token + _SUFFIX!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
