"""function-role-without-get-encryption-config-denied-reading-tracing-encryption."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-role-without-get-encryption-config-denied-reading-tracing-encryption"
GROUP = "function-reads-tracing-config"
SERVICES = ["lambda", "xray"]

_HANDLER = '''
import boto3
from botocore.exceptions import ClientError

xray = boto3.client("xray")


def handler(event, context):
    try:
        config = xray.get_encryption_config()["EncryptionConfig"]
    except ClientError as err:
        return {"refused": err.response["Error"]["Code"], "detail": err.response["Error"]["Message"]}
    return {"config": {k: config.get(k) for k in ("Type", "Status", "KeyId")}}
'''

# The assumed-role session a denial names: the execution role, and a session named after the function.
_SESSION = re.compile(r"arn:aws[\w-]*:sts::\d{12}:assumed-role/(?P<role>[\w+=,.@-]+)/(?P<session>[\w+=,.@-]+)")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + 60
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
                raise AssertionError(f"log group kept reappearing; {clean} clean reads at the deadline")
            time.sleep(2)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _HANDLER)
    return buf.getvalue()


def _trusting_role(iam, name: str, principal: str) -> str:
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    return iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]


def _reader(ctx, iam, lam, logs, grant: bool) -> tuple[str, str]:
    """A function whose role holds xray:GetEncryptionConfig when ``grant`` is set, else no policy."""
    role = ctx.unique_name("sim2real-xsvc-xrr-")
    _trusting_role(iam, role, "lambda.amazonaws.com")
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    if grant:
        iam.put_role_policy(RoleName=role, PolicyName="read-encryption", PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "xray:GetEncryptionConfig", "Resource": "*"}],
        }))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-encryption"), "NoSuchEntity"))
    fn = ctx.unique_name("sim2real-xsvc-xreader-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="main.handler",
                Role=f"arn:aws:iam::{ctx.account}:role/{role}", Code={"ZipFile": _package()},
                Timeout=30, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn, role


def _ask(lam, fn: str) -> dict:
    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = resp["Payload"].read()
    assert "FunctionError" not in resp, f"the handler raised: {body[:300]!r}"
    return json.loads(body)


def _ask_until_read(lam, fn: str) -> dict:
    """Invoke until the read is allowed; an AccessDeniedException here is the grant propagating."""
    for attempt in range(10):
        answer = _ask(lam, fn)
        if answer.get("refused") != "AccessDeniedException":
            return answer
        time.sleep(min(2 ** attempt, 15))
    return answer


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A function whose execution role lacks xray:GetEncryptionConfig is refused AccessDeniedException
    reading the tracing encryption configuration; a twin role granting it reads the caller's config.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    xray = ctx.client("xray")

    bare, bare_role = _reader(ctx, iam, lam, logs, grant=False)
    granted, _ = _reader(ctx, iam, lam, logs, grant=True)

    # Positive control: the granted twin reads the same configuration the caller reads.
    answer = _ask_until_read(lam, granted)
    assert set(answer) == {"config"}, f"the granted read answered {answer.get('refused')!r}"
    direct = xray.get_encryption_config()["EncryptionConfig"]
    mine = {k: direct.get(k) for k in ("Type", "Status", "KeyId")}
    assert answer["config"] == mine, (
        f"the function read type {answer['config'].get('Type')!r} status "
        f"{answer['config'].get('Status')!r}; the caller read {mine['Type']!r} {mine['Status']!r}"
    )

    # The one break: the role carries no permission for the read.
    refused = _ask(lam, bare)
    detail = refused.get("detail", "")
    got = (refused.get("refused"), _SESSION.sub("<session>", detail))
    expected = (
        "AccessDeniedException",
        "User: <session> is not authorized to perform: xray:GetEncryptionConfig "
        "because no identity-based policy allows the xray:GetEncryptionConfig action",
    )
    assert got == expected, (
        f"the ungranted read answered {got[0]!r} with {got[1]!r}, expected the identity-policy denial"
    )
    sessions = [(m.group("role"), m.group("session")) for m in _SESSION.finditer(detail)]
    assert sessions == [(bare_role, bare)], (
        f"the denial named {len(sessions)} session(s); expected one of the function's own role, "
        f"named after the function"
    )
    assert "config" not in refused, "the refused read still handed the function a configuration"

    # The twin still reads after the refusal: the denial is the role's, not the service's.
    again = _ask(lam, granted)
    assert again == {"config": mine}, f"the granted twin's second read answered {sorted(again)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
