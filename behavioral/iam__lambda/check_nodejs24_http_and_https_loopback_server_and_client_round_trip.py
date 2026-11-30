"""nodejs24-http-and-https-loopback-server-and-client-round-trip."""
from __future__ import annotations

import io
import json
import subprocess
import tempfile
import textwrap
import time
import zipfile
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "nodejs24-http-and-https-loopback-server-and-client-round-trip"
GROUP = "nodejs-environment"
SERVICES = ["iam", "lambda"]


_RUNTIME = "nodejs24.x"
_FILES = {"index.js": """\
const http = require("node:http");
const https = require("node:https");

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve(server.address().port));
  });
}

function requestOnce(mod, options) {
  return new Promise((resolve, reject) => {
    const req = mod.request(options, (res) => {
      let body = "";
      res.on("data", (chunk) => { body += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, body }));
    });
    req.on("error", reject);
    req.end();
  });
}

exports.handler = async (event) => {
  const httpServer = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("http:" + event.token);
  });
  const httpPort = await listen(httpServer);
  const httpResult = await requestOnce(http, {
    host: "127.0.0.1", port: httpPort, path: "/", method: "GET",
  });
  await new Promise((resolve) => httpServer.close(resolve));

  const httpsServer = https.createServer({ key: event.tlsKey, cert: event.tlsCert }, (req, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("https:" + event.token);
  });
  const httpsPort = await listen(httpsServer);
  const httpsResult = await requestOnce(https, {
    host: "127.0.0.1", port: httpsPort, path: "/", method: "GET", rejectUnauthorized: false,
  });
  await new Promise((resolve) => httpsServer.close(resolve));

  return {
    httpStatus: httpResult.status, httpBody: httpResult.body,
    httpsStatus: httpsResult.status, httpsBody: httpsResult.body,
  };
};
"""}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A nodejs24.x function's node:http and node:https each stand up a server on 127.0.0.1 and
    serve a value only the live request/response round trip can produce to the matching client.

    Reference: https://nodejs.org/docs/latest-v24.x/api/http.html#httpcreateserveroptions-requestlistener
    Reference: https://nodejs.org/docs/latest-v24.x/api/https.html#httpscreateserveroptions-requestlistener
    """
    token = ctx.unique_name("tok-")
    tls = _self_signed_cert_and_key("127.0.0.1")
    role_arn = _bare_execution_role(ctx)
    fn_name = _deploy(ctx, role_arn, _FILES)
    out = _call(ctx, fn_name, {"token": token, "tlsKey": tls["key_pem"], "tlsCert": tls["cert_pem"]})

    assert out["httpStatus"] == 200, f"the loopback http client got status {out['httpStatus']!r}"
    assert out["httpBody"] == f"http:{token}", f"the loopback http round trip returned {out['httpBody']!r}"
    assert out["httpsStatus"] == 200, f"the loopback https client got status {out['httpsStatus']!r}"
    assert out["httpsBody"] == f"https:{token}", f"the loopback https round trip returned {out['httpsBody']!r}"


def _self_signed_cert_and_key(common_name: str) -> dict:
    """A freshly generated, disposable self-signed cert+key pair for a loopback TLS listener."""
    require_tools("openssl")
    with tempfile.TemporaryDirectory() as tmp:
        key_path, cert_path = Path(tmp, "key.pem"), Path(tmp, "cert.pem")
        proc = subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-subj", f"/CN={common_name}", "-keyout", str(key_path), "-out", str(cert_path)],
            capture_output=True, text=True, timeout=30,
        )
        if proc.returncode != 0 or not (key_path.exists() and cert_path.exists()):
            raise AssertionError(f"openssl failed to generate a test certificate: {proc.stderr[:300]!r}")
        return {"key_pem": key_path.read_text(), "cert_pem": cert_path.read_text()}


def _undo_or_raise(action, *absent_codes: str):
    """Wrap a teardown action so only its own not-found codes mean the resource is already gone."""

    def _run() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _run


def _until(check, is_done, *, budget_s: float, every_s: float, what: str):
    """Call ``check()`` until ``is_done`` holds; raise naming ``what`` past ``budget_s``."""
    stop_at = time.monotonic() + budget_s
    last = None
    while True:
        last = check()
        if is_done(last):
            return last
        if time.monotonic() >= stop_at:
            raise AssertionError(f"{what}: still unmet after {budget_s}s, last seen {last!r}")
        time.sleep(every_s)


def _package(sources: dict) -> bytes:
    """A .zip deployment package built from ``{archive path: source text}``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, source in sorted(sources.items()):
            zf.writestr(path, textwrap.dedent(source))
    return buf.getvalue()


def _bare_execution_role(ctx) -> str:
    """A fresh Lambda execution role with no attached permissions; the function writes no logs."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-xsvc-role-")
    trust_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                        "Principal": {"Service": "lambda.amazonaws.com"}}],
    })
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=trust_policy,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo_or_raise(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    return role_arn


def _deploy(ctx, role_arn: str, sources: dict, *, timeout_s: int = 60) -> str:
    """Create a function from ``sources``, retrying through IAM propagation, until it is Active."""
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-xsvc-fn-")

    def _try_create():
        try:
            return lam.create_function(
                FunctionName=fn_name, Runtime=_RUNTIME, Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _package(sources)}, Timeout=timeout_s, MemorySize=256,
                Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            detail = exc.response["Error"]
            if detail["Code"] == "InvalidParameterValueException" and "cannot be assumed" in detail.get("Message", ""):
                return None
            raise

    _until(_try_create, lambda r: r is not None, budget_s=90, every_s=3,
           what="CreateFunction accepting the fresh execution role")
    ctx.on_cleanup(_undo_or_raise(lambda: lam.delete_function(FunctionName=fn_name),
                                  "ResourceNotFoundException"))

    state = _until(lambda: lam.get_function_configuration(FunctionName=fn_name)["State"],
                   lambda s: s in ("Active", "Failed"), budget_s=90, every_s=1,
                   what=f"{fn_name} leaving the Pending state")
    assert state == "Active", f"{fn_name} settled into {state!r} instead of Active"
    return fn_name


def _call(ctx, fn_name: str, payload: dict | None = None) -> dict:
    """The decoded result of one synchronous invoke; fails loudly on a reported FunctionError."""
    response = ctx.client("lambda").invoke(
        FunctionName=fn_name, InvocationType="RequestResponse",
        Payload=json.dumps(payload or {}).encode("utf-8"),
    )
    raw = response["Payload"].read()
    error = response.get("FunctionError")
    assert error is None, f"the function raised ({error}): {raw[:600]!r}"
    return json.loads(raw)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
