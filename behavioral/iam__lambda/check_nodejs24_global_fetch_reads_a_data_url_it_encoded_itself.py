"""nodejs24-global-fetch-reads-a-data-url-it-encoded-itself."""
from __future__ import annotations

import io
import json
import textwrap
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs24-global-fetch-reads-a-data-url-it-encoded-itself"
GROUP = "nodejs-environment"
SERVICES = ["iam", "lambda"]


_RUNTIME = "nodejs24.x"
_FILES = {"index.js": """\
exports.handler = async (event) => {
  const encoded = Buffer.from(event.text, "utf8").toString("base64");
  const url = `data:text/plain;base64,${encoded}`;

  const res = await fetch(url);
  const body = await res.text();

  return {
    ok: res.ok,
    status: res.status,
    contentType: res.headers.get("content-type"),
    body,
  };
};
"""}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A nodejs24.x function's global fetch resolves a data: URL it built itself and reads back
    exactly the bytes it base64-encoded into it.

    Reference: https://nodejs.org/docs/latest-v24.x/api/globals.html#fetch
    """
    text = "nodejs24 global fetch data url " + ctx.unique_name("")
    role_arn = _bare_execution_role(ctx)
    fn_name = _deploy(ctx, role_arn, _FILES)
    out = _call(ctx, fn_name, {"text": text})

    assert out["ok"] is True, f"fetching the data: URL did not report ok: {out!r}"
    assert out["status"] == 200, f"fetching the data: URL returned status {out['status']!r}"
    assert out["contentType"] == "text/plain", (
        f"the data: URL's declared media type came back as {out['contentType']!r}"
    )
    assert out["body"] == text, f"fetch(data:) returned {out['body']!r}, expected the encoded text back"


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
