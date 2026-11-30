"""code-location-download-requires-signature."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import time
import urllib.error
import urllib.request
import zipfile
from urllib.parse import urlparse, urlunparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-location-download-requires-signature"
GROUP = "negative-classes"
SERVICES = ["lambda", "iam"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]

_SIGNATURE_DOES_NOT_MATCH = (
    "The request signature we calculated does not match the signature you provided. "
    "Check your key and signing method."
)

_SOURCE = 'MARKER = "codeloc"\n\n\ndef handler(event, context):\n    return {"marker": MARKER}\n'


@tags(
    "axis:rejection",
    "concern:negative-classes",
    "plane:data",
    "dp:endpoint",
    "cap:unclassified",
)
def run(ctx) -> None:
    """The presigned URL GetFunction returns as Code.Location refuses a GET whose SigV4 query
    signature has been zeroed, and serves the uploaded deployment package byte-for-byte when the
    signature is left intact.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_FunctionCodeLocation.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role_arn = _create_execution_role(ctx, iam)
    uploaded = _make_zip({"index.py": _SOURCE})

    fn = ctx.unique_name("sim2real-behav-codeloc-neg-")
    _create_function(
        ctx,
        lam,
        FunctionName=fn,
        Runtime="python3.12",
        Role=role_arn,
        Handler="index.handler",
        Code={"ZipFile": uploaded},
        MemorySize=128,
        Timeout=10,
        Tags={"sim2real": CHECK},
    )
    _wait_active(ctx, lam, fn)

    got = lam.get_function(FunctionName=fn)
    location = got["Code"].get("Location") or ""
    reported = got["Configuration"]["CodeSha256"]
    assert location.startswith("https://"), (
        f"GetFunction must report Code.Location as an absolute https presigned URL, got "
        f"{_url_shape(location)} (Code keys: {sorted(got['Code'])})"
    )

    # Negative: zero the X-Amz-Signature query value and dial the URL through the ctx helper.
    forged = _zero_query_signature(location)
    assert forged != location, (
        "Code.Location carried no X-Amz-Signature query parameter to forge; the presign shape is "
        f"not the expected SigV4 query form: {_url_shape(location)}"
    )
    refusal = _expect_refused(ctx, forged, method="GET")
    assert refusal == (403, "SignatureDoesNotMatch", _SIGNATURE_DOES_NOT_MATCH), (
        f"a GET of Code.Location with a zeroed signature returned {refusal!r}; a forged presign "
        "must be refused with 403 SignatureDoesNotMatch"
    )

    # Positive control: the intact URL serves 200 and the exact bytes that were uploaded.
    status, served = _fetch(ctx, location, method="GET")
    assert status == 200, f"the intact Code.Location returned HTTP {status}, expected 200"
    assert served == uploaded, (
        f"the intact Code.Location served {len(served)} bytes hashing to {_b64_sha256(served)!r}, "
        f"not the {len(uploaded)}-byte package uploaded (hash {_b64_sha256(uploaded)!r})"
    )
    assert _b64_sha256(served) == reported, (
        f"the archive served by the intact Code.Location hashes to {_b64_sha256(served)!r} but "
        f"GetFunction reported CodeSha256 {reported!r}"
    )
    assert _zip_member(served, "index.py") == _SOURCE, (
        "the intact Code.Location did not serve the handler source that was uploaded; got "
        f"{_zip_member(served, 'index.py')!r}"
    )


def _make_zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _b64_sha256(payload: bytes) -> str:
    return base64.b64encode(hashlib.sha256(payload).digest()).decode()


def _zip_member(archive: bytes, member: str) -> str:
    with zipfile.ZipFile(io.BytesIO(archive)) as zf:
        names = zf.namelist()
        if member not in names:
            raise AssertionError(
                f"the downloaded deployment package has no {member!r} member; namelist={names}"
            )
        return zf.read(member).decode()


def _zero_query_signature(url: str) -> str:
    """Return the URL with its X-Amz-Signature query value replaced by zeros of the same length.

    Keeping the length preserves the request shape so only the signature itself is invalid.
    """
    parts = urlparse(url)
    fields = [
        ("X-Amz-Signature=" + "0" * (len(f) - len("X-Amz-Signature=")))
        if f.startswith("X-Amz-Signature=") else f
        for f in parts.query.split("&")
    ]
    return urlunparse(parts._replace(query="&".join(fields)))


def _url_shape(url: str) -> str:
    """A presigned URL for a failure message: scheme, host and query parameter names only, never
    the signature, credential or object key."""
    parts = urlparse(url)
    names = sorted({f.split("=", 1)[0] for f in parts.query.split("&") if f})
    return f"{parts.scheme}://{parts.netloc} (query params: {names})"


def _ssl_context(verify):
    import ssl

    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _fetch(
    ctx, url: str, *, method: str = "GET", headers=None, body=None, timeout_s: float = 60.0
):
    """Dial a service-published URL through the ctx endpoint helper; return (status, body)."""
    target, route = ctx.endpoint_route(url)
    merged = dict(route)
    if headers:
        merged.update(headers)
    req = urllib.request.Request(target, method=method, headers=merged, data=body)
    _ctxt = _ssl_context(ctx.http_verify)
    with urllib.request.urlopen(req, timeout=timeout_s, context=_ctxt) as resp:
        return resp.status, resp.read()


def _expect_refused(ctx, url: str, *, method: str = "GET", headers=None, body=None):
    """Dial the URL and return (HTTP status, S3 error <Code>, <Message>). A 2xx raises."""
    try:
        status, _ = _fetch(ctx, url, method=method, headers=headers, body=body)
    except urllib.error.HTTPError as exc:
        body_xml = exc.read() or b""
        code = re.search(rb"<Code>([^<]*)</Code>", body_xml)
        message = re.search(rb"<Message>([^<]*)</Message>", body_xml)
        return (exc.code, code.group(1).decode() if code else None,
                message.group(1).decode() if message else None)
    raise AssertionError(f"expected the unsigned/forged request to be refused, got HTTP {status}")


def _create_execution_role(ctx, iam) -> str:
    role_name = ctx.unique_name("sim2real-behav-codeloc-neg-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=_MARK,
    )
    ctx.on_cleanup(lambda: _iam_tolerating_absent(iam.delete_role, RoleName=role_name))
    policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
    ctx.on_cleanup(lambda: _iam_tolerating_absent(
        iam.detach_role_policy, RoleName=role_name, PolicyArn=policy_arn
    ))
    return role["Role"]["Arn"]


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _create_function(ctx, lam, **kwargs):
    name = kwargs["FunctionName"]
    ctx.on_cleanup(lambda: _delete_function(ctx, lam, name))
    deadline = time.monotonic() + _budget_s(ctx, 90.0)
    last = None
    while time.monotonic() < deadline:
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response.get("Error", {})
            if not (err.get("Code") == "InvalidParameterValueException"
                    and "cannot be assumed" in (err.get("Message") or "")):
                raise
            last = err.get("Code")
            time.sleep(2.0)
    if _budget_spent(ctx):
        raise TimeoutError(f"CreateFunction({name}): the run budget ended first; not graded")
    raise AssertionError(
        f"CreateFunction({name}) never succeeded within 90s; last error code {last}"
    )


def _delete_function(ctx, lam, name: str) -> None:
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
            raise


def _iam_tolerating_absent(call, **kwargs) -> None:
    try:
        call(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
            raise


def _wait_active(ctx, lam, name: str, timeout_s: float = 120.0) -> dict:
    deadline = time.monotonic() + _budget_s(ctx, timeout_s)
    last = None
    while time.monotonic() < deadline:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get("State") == "Failed":
            raise AssertionError(
                f"{name} entered State=Failed: {cfg.get('StateReasonCode')} "
                f"{cfg.get('StateReason')}"
            )
        if cfg.get("State") == "Active":
            return cfg
        last = (cfg.get("State"), cfg.get("StateReasonCode"))
        time.sleep(2.0)
    if _budget_spent(ctx):
        raise TimeoutError(f"{name} to reach State=Active: the run budget ended first; not graded")
    raise AssertionError(
        f"{name} did not reach State=Active within {timeout_s}s; last (State, StateReasonCode) "
        f"{last}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
