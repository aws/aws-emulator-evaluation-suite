"""java21-arm64-uname-machine-is-aarch64-and-jvm-spec-is-21."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "java21-arm64-uname-machine-is-aarch64-and-jvm-spec-is-21"
GROUP = "runtime-identity"
SERVICES = ["lambda"]

RUNTIME = "java21"
ARCH = "arm64"

# probe/Uname.class, compiled with `javac --release 21` from this source:
#
#   package probe;
#   public class Uname {
#       public Map<String, Object> handle(Map<String, Object> event) throws Exception {
#           Process proc = new ProcessBuilder("uname", "-m").redirectErrorStream(false).start();
#           String out = read(proc.getInputStream());
#           String err = read(proc.getErrorStream());
#           boolean done = proc.waitFor(10, TimeUnit.SECONDS);
#           Map<String, Object> result = new HashMap<>();
#           result.put("uname_rc", done ? proc.exitValue() : -1);
#           result.put("uname_out", out.trim());
#           result.put("uname_err", err.trim());
#           result.put("os_arch", System.getProperty("os.arch"));
#           result.put("spec_version", System.getProperty("java.specification.version"));
#           result.put("execution_env", System.getenv("AWS_EXECUTION_ENV"));
#           return result;
#       }
#       // read(): InputStream.transferTo a ByteArrayOutputStream, decoded as UTF-8
#   }
_CLASS_B64 = (
    "yv66vgAAAEEAhgoAAgADBwAEDAAFAAYBABBqYXZhL2xhbmcvT2JqZWN0AQAGPGluaXQ+AQADKClWBwAIAQAYamF2YS9sYW5n"
    "L1Byb2Nlc3NCdWlsZGVyBwAKAQAQamF2YS9sYW5nL1N0cmluZwgADAEABXVuYW1lCAAOAQACLW0KAAcAEAwABQARAQAWKFtM"
    "amF2YS9sYW5nL1N0cmluZzspVgoABwATDAAUABUBABNyZWRpcmVjdEVycm9yU3RyZWFtAQAdKFopTGphdmEvbGFuZy9Qcm9j"
    "ZXNzQnVpbGRlcjsKAAcAFwwAGAAZAQAFc3RhcnQBABUoKUxqYXZhL2xhbmcvUHJvY2VzczsKABsAHAcAHQwAHgAfAQARamF2"
    "YS9sYW5nL1Byb2Nlc3MBAA5nZXRJbnB1dFN0cmVhbQEAFygpTGphdmEvaW8vSW5wdXRTdHJlYW07CgAhACIHACMMACQAJQEA"
    "C3Byb2JlL1VuYW1lAQAEcmVhZAEAKShMamF2YS9pby9JbnB1dFN0cmVhbTspTGphdmEvbGFuZy9TdHJpbmc7CgAbACcMACgA"
    "HwEADmdldEVycm9yU3RyZWFtBQAAAAAAAAAKCQAsAC0HAC4MAC8AMAEAHWphdmEvdXRpbC9jb25jdXJyZW50L1RpbWVVbml0"
    "AQAHU0VDT05EUwEAH0xqYXZhL3V0aWwvY29uY3VycmVudC9UaW1lVW5pdDsKABsAMgwAMwA0AQAHd2FpdEZvcgEAIyhKTGph"
    "dmEvdXRpbC9jb25jdXJyZW50L1RpbWVVbml0OylaBwA2AQARamF2YS91dGlsL0hhc2hNYXAKADUAAwgAOQEACHVuYW1lX3Jj"
    "CgAbADsMADwAPQEACWV4aXRWYWx1ZQEAAygpSQoAPwBABwBBDABCAEMBABFqYXZhL2xhbmcvSW50ZWdlcgEAB3ZhbHVlT2YB"
    "ABYoSSlMamF2YS9sYW5nL0ludGVnZXI7CwBFAEYHAEcMAEgASQEADWphdmEvdXRpbC9NYXABAANwdXQBADgoTGphdmEvbGFu"
    "Zy9PYmplY3Q7TGphdmEvbGFuZy9PYmplY3Q7KUxqYXZhL2xhbmcvT2JqZWN0OwgASwEACXVuYW1lX291dAoACQBNDABOAE8B"
    "AAR0cmltAQAUKClMamF2YS9sYW5nL1N0cmluZzsIAFEBAAl1bmFtZV9lcnIIAFMBAAdvc19hcmNoCABVAQAHb3MuYXJjaAoA"
    "VwBYBwBZDABaAFsBABBqYXZhL2xhbmcvU3lzdGVtAQALZ2V0UHJvcGVydHkBACYoTGphdmEvbGFuZy9TdHJpbmc7KUxqYXZh"
    "L2xhbmcvU3RyaW5nOwgAXQEADHNwZWNfdmVyc2lvbggAXwEAGmphdmEuc3BlY2lmaWNhdGlvbi52ZXJzaW9uCABhAQANZXhl"
    "Y3V0aW9uX2VudggAYwEAEUFXU19FWEVDVVRJT05fRU5WCgBXAGUMAGYAWwEABmdldGVudgcAaAEAHWphdmEvaW8vQnl0ZUFy"
    "cmF5T3V0cHV0U3RyZWFtCgBnAAMKAGsAbAcAbQwAbgBvAQATamF2YS9pby9JbnB1dFN0cmVhbQEACnRyYW5zZmVyVG8BABko"
    "TGphdmEvaW8vT3V0cHV0U3RyZWFtOylKCQBxAHIHAHMMAHQAdQEAIWphdmEvbmlvL2NoYXJzZXQvU3RhbmRhcmRDaGFyc2V0"
    "cwEABVVURl84AQAaTGphdmEvbmlvL2NoYXJzZXQvQ2hhcnNldDsKAGcAdwwAeAB5AQAIdG9TdHJpbmcBAC4oTGphdmEvbmlv"
    "L2NoYXJzZXQvQ2hhcnNldDspTGphdmEvbGFuZy9TdHJpbmc7AQAEQ29kZQEAD0xpbmVOdW1iZXJUYWJsZQEABmhhbmRsZQEA"
    "IChMamF2YS91dGlsL01hcDspTGphdmEvdXRpbC9NYXA7AQANU3RhY2tNYXBUYWJsZQEACkV4Y2VwdGlvbnMHAIEBABNqYXZh"
    "L2xhbmcvRXhjZXB0aW9uAQAJU2lnbmF0dXJlAQBsKExqYXZhL3V0aWwvTWFwPExqYXZhL2xhbmcvU3RyaW5nO0xqYXZhL2xh"
    "bmcvT2JqZWN0Oz47KUxqYXZhL3V0aWwvTWFwPExqYXZhL2xhbmcvU3RyaW5nO0xqYXZhL2xhbmcvT2JqZWN0Oz47AQAKU291"
    "cmNlRmlsZQEAClVuYW1lLmphdmEAIQAhAAIAAAAAAAMAAQAFAAYAAQB6AAAAHQABAAEAAAAFKrcAAbEAAAABAHsAAAAGAAEA"
    "AAAKAAEAfAB9AAMAegAAATcABgAHAAAAqrsAB1kFvQAJWQMSC1NZBBINU7cADwO2ABK2ABZNLLYAGrgAIE4stgAmuAAgOgQs"
    "FAApsgArtgAxNgW7ADVZtwA3OgYZBhI4FQWZAAostgA6pwAEArgAPrkARAMAVxkGEkottgBMuQBEAwBXGQYSUBkEtgBMuQBE"
    "AwBXGQYSUhJUuABWuQBEAwBXGQYSXBJeuABWuQBEAwBXGQYSYBJiuABkuQBEAwBXGQawAAAAAgB7AAAAMgAMAAAADAAdAA0A"
    "JQAOAC4ADwA6ABAAQwARAF0AEgBrABMAegAUAIkAFQCYABYApwAXAH4AAABDAAL/AFMABwcAIQcARQcAGwcACQcACQEHAEUA"
    "AgcARQcACf8AAAAHBwAhBwBFBwAbBwAJBwAJAQcARQADBwBFBwAJAQB/AAAABAABAIAAggAAAAIAgwAKACQAJQACAHoAAAA2"
    "AAIAAgAAABa7AGdZtwBpTCortgBqWCuyAHC2AHawAAAAAQB7AAAADgADAAAAGwAIABwADgAdAH8AAAAEAAEAgAABAIQAAAAC"
    "AIU="
)
_CLASS_SHA256 = "ebcdcc3c38eb0406c8cf68be9d61deafce8c70884bf0628a7be23bf3a06ba305"

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_ROLE_PENDING = "The role defined for the function cannot be assumed by Lambda."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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


def _package() -> bytes:
    """The compiled handler class at its package path, after checking its bytes."""
    data = base64.b64decode("".join(_CLASS_B64))
    digest = hashlib.sha256(data).hexdigest()
    assert digest == _CLASS_SHA256, f"embedded class digest is {digest!r}"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("probe/Uname.class", data)
    return buf.getvalue()


def _execution_role(ctx, iam) -> str:
    """A role Lambda may assume that grants nothing: the handler calls no AWS API."""
    name = ctx.unique_name("sim2real-behav-uname-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create(lam, **kwargs) -> None:
    """CreateFunction, retried with backoff only while the new role is still propagating."""
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Message") != _ROLE_PENDING or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A java21 function on arm64 runs where `uname -m` prints aarch64, the JVM's os.arch is aarch64,
    and its specification version is 21 with AWS_EXECUTION_ENV naming the runtime.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/foundation-arch.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/java-handler.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _execution_role(ctx, iam)
    fn = ctx.unique_name("sim2real-behav-java21arm-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create(
        lam, FunctionName=fn, Runtime=RUNTIME, Handler="probe.Uname::handle", Role=role_arn,
        Code={"ZipFile": _package()}, Architectures=[ARCH], MemorySize=512, Timeout=30,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    cfg = lam.get_function_configuration(FunctionName=fn)
    assert (cfg["Runtime"], cfg["Architectures"]) == (RUNTIME, [ARCH]), (
        f"configuration reads back Runtime={cfg['Runtime']!r} Architectures={cfg['Architectures']!r}"
    )

    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    raw = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke answered {resp['StatusCode']!r} FunctionError={resp.get('FunctionError')!r}: {raw!r}"
    )
    got = json.loads(raw)

    assert (got["uname_rc"], got["uname_out"], got["uname_err"]) == (0, "aarch64", ""), (
        f"`uname -m` in the function exited {got['uname_rc']!r} printing {got['uname_out']!r} "
        f"(stderr {got['uname_err']!r}), expected aarch64"
    )
    assert got["os_arch"] == "aarch64", f"System.getProperty(os.arch) was {got['os_arch']!r}"
    assert got["spec_version"] == "21", (
        f"java.specification.version was {got['spec_version']!r}"
    )
    assert got["execution_env"] == "AWS_Lambda_java21", (
        f"AWS_EXECUTION_ENV was {got['execution_env']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
