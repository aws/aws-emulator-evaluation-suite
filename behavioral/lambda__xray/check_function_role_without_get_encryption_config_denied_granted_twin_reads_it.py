"""function-role-without-get-encryption-config-denied-granted-twin-reads-it."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-role-without-get-encryption-config-denied-granted-twin-reads-it"
GROUP = "execution-role-permissions"
SERVICES = ["lambda", "xray"]

_RUNTIME = "python3.13"

_READER = '''
import boto3
from botocore.exceptions import ClientError

xray = boto3.client("xray")


def handler(event, context):
    try:
        xray.get_sampling_rules()
    except ClientError as exc:
        return {"step": "warmup", "code": exc.response["Error"].get("Code")}
    try:
        cfg = xray.get_encryption_config()["EncryptionConfig"]
    except ClientError as exc:
        err = exc.response["Error"]
        return {"step": "read", "code": err.get("Code"), "message": err.get("Message")}
    return {"step": "done", "config": {k: cfg.get(k) for k in ("Status", "KeyId", "Type")}}
'''


def _undo(fn, *absent: str):
    """Cleanup wrapper: the resource's own not-found codes mean done, anything else raises."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _clear_log_group(logs, group: str, budget_s: float = 120.0) -> None:
    """Delete ``group`` until it stays absent for three reads; raise if it never settles."""
    limit = time.monotonic() + budget_s
    quiet = 0
    while quiet < 3:
        hits = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(h["logGroupName"] == group for h in hits):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < 3:
            if time.monotonic() > limit:
                raise AssertionError(f"{group!r} did not stay deleted within {budget_s}s")
            time.sleep(2)


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _ask(lam, fn: str) -> dict:
    """Invoke until the ungated warm-up call passes, at most 10 tries.

    The warm-up succeeds once the role's policy is in effect.
    """
    reply: dict = {}
    for attempt in range(10):
        resp = lam.invoke(FunctionName=fn, Payload=b"{}")
        reply = json.loads(resp["Payload"].read())
        assert "FunctionError" not in resp, f"{fn!r} raised: {reply!r}"
        if reply["step"] != "warmup":
            return reply
        time.sleep(min(2 ** attempt, 15))
    return reply


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A function whose execution role lacks xray:GetEncryptionConfig is refused the read, while a
    twin whose role grants it reads the same encryption configuration the account reports.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    xray = ctx.client("xray")
    logs = ctx.client("logs")

    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("reader.py", _READER)
    package = buf.getvalue()

    def function_with(actions: list[str], label: str) -> tuple[str, str]:
        role = ctx.unique_name(f"sim2real-xsvc-xec-{label}r-")
        iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                        Tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(_undo(lambda: _delete_role(iam, role), "NoSuchEntity"))
        iam.put_role_policy(RoleName=role, PolicyName="xray-reads", PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
        }))
        role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]
        fn = ctx.unique_name(f"sim2real-xsvc-xec-{label}-")
        ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{fn}"))
        for attempt in range(10):
            try:
                lam.create_function(
                    FunctionName=fn, Runtime=_RUNTIME, Role=role_arn, Handler="reader.handler",
                    Code={"ZipFile": package}, Timeout=30, Tags={"sim2real": CHECK})
                break
            except ClientError as exc:
                # A role this new may not be assumable by Lambda yet.
                if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                    raise
                time.sleep(min(2 ** attempt, 10))
        ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
        lam.get_waiter("function_active_v2").wait(
            FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
        return role, fn

    _, granted_fn = function_with(["xray:GetSamplingRules", "xray:GetEncryptionConfig"], "ok")
    _, denied_fn = function_with(["xray:GetSamplingRules"], "no")

    granted = _ask(lam, granted_fn)
    assert granted["step"] == "done", f"the granted function could not read the config: {granted!r}"
    direct = xray.get_encryption_config()["EncryptionConfig"]
    caller_view = {k: direct.get(k) for k in ("Status", "KeyId", "Type")}
    assert granted["config"] == caller_view, (
        f"the function read {granted['config']!r}; the caller read {caller_view!r}"
    )

    denied = _ask(lam, denied_fn)
    assert denied["step"] == "read", f"expected the read itself to be refused, got {denied!r}"
    # The message names the caller's session, so only its stable fragments are graded.
    assert denied["code"] == "AccessDeniedException", (
        f"expected AccessDeniedException, got {denied!r}"
    )
    for fragment in ("xray:GetEncryptionConfig", f"/{denied_fn} ", "no identity-based policy allows"):
        assert fragment in denied["message"], (
            f"the refusal does not name {fragment!r}: {denied['message']!r}"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
