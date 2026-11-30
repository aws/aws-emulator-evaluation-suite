"""new-function-settles-active-and-first-invoke-digests-its-payload."""
from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'new-function-settles-active-and-first-invoke-digests-its-payload'
GROUP = 'function-state'
SERVICES = ['lambda']

_TAG = {"sim2real": "new-function-settles-active"}
_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_SOURCE = (
    "import hashlib\n\n"
    "def handler(event, context):\n"
    "    text = event['text']\n"
    "    return {'sha256': hashlib.sha256(text.encode()).hexdigest(), 'length': len(text)}\n"
)
# A new function starts Pending or is already Active; no other State is a valid start.
_STATES = ("Pending", "Active")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _create_with_role_retry(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assumed" not in msg:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _until_active(lam, name: str) -> dict:
    """Poll GetFunctionConfiguration to the terminal State Active; Failed raises with its reason."""
    deadline = time.monotonic() + 180
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get("State") == "Active":
            return cfg
        if cfg.get("State") == "Failed":
            raise AssertionError(f"function reached Failed: {cfg.get('StateReasonCode')!r} {cfg.get('StateReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"function never became Active; last State {cfg.get('State')!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A newly created function settles to State Active with a Successful last update, both read views
    agree, and its first invoke runs the uploaded code on the payload sent.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-settle-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-settle-fn-")
    ctx.on_cleanup(lambda f=fn: _reap_log_group(logs, f"/aws/lambda/{f}"))
    created = _create_with_role_retry(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _package()}, Timeout=15, Tags=_TAG,
    )
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f), "ResourceNotFoundException"))
    assert created["State"] in _STATES, f"CreateFunction answered State {created['State']!r}, not a valid starting State"

    cfg = _until_active(lam, fn)
    assert cfg["LastUpdateStatus"] == "Successful", (
        f"an Active new function reports LastUpdateStatus {cfg['LastUpdateStatus']!r}, expected 'Successful'"
    )
    assert cfg["FunctionArn"] == created["FunctionArn"], "the configuration read names a different function ARN"

    full = lam.get_function(FunctionName=fn)["Configuration"]
    assert (full["State"], full["LastUpdateStatus"]) == ("Active", "Successful"), (
        f"GetFunction reports State/LastUpdateStatus {(full['State'], full['LastUpdateStatus'])!r}"
    )
    assert full["RevisionId"] == cfg["RevisionId"], (
        "GetFunction and GetFunctionConfiguration disagree on RevisionId for an unchanged function"
    )

    text = ctx.unique_name("payload-")
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"text": text}).encode())
    body = json.loads(resp["Payload"].read())
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"first invoke of the Active function failed: {resp['StatusCode']!r} {resp.get('FunctionError')!r} {body!r}"
    )
    want = {"sha256": hashlib.sha256(text.encode()).hexdigest(), "length": len(text)}
    assert body == want, f"the function returned {body!r}, expected the digest of the sent payload {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
