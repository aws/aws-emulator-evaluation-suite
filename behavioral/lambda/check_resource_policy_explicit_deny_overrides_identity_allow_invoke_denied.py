"""resource-policy-explicit-deny-overrides-identity-allow-invoke-denied."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-policy-explicit-deny-overrides-identity-allow-invoke-denied"
GROUP = "permissions"
SERVICES = ["lambda"]

_ROLE_NOT_READY = "The role defined for the function cannot be assumed by Lambda."
_HANDLER = (
    "import json\n"
    "def handler(event, context):\n"
    "    return {'echo': event.get('note')}\n"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _trust(principal: dict) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}],
    })


def _invoke(client, fn: str, note: str) -> dict:
    resp = client.invoke(FunctionName=fn, Payload=json.dumps({"note": note}).encode())
    body = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"the handler failed: {body!r}"
    return body


def _until(call, want_denied: bool):
    """Retry ``call`` while IAM or the resource policy propagates, until it is (or is not) denied."""
    for attempt in range(10):
        try:
            result = call()
            if not want_denied:
                return result
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "AccessDeniedException":
                raise
            if want_denied:
                return err["Code"], err.get("Message")
        if attempt == 9:
            raise AssertionError(
                f"after 10 attempts the invoke was still {'served' if want_denied else 'denied'}"
            )
        time.sleep(min(2 ** attempt, 8))  # policy propagation exposes no readiness signal


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An explicit Deny in a function's resource policy refuses Invoke to a same-account role
    whose own identity policy allows it; deleting that policy restores the role's invokes.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    exec_role = ctx.unique_name("sim2real-denyrp-exec-")
    exec_arn = iam.create_role(
        RoleName=exec_role, AssumeRolePolicyDocument=_trust({"Service": "lambda.amazonaws.com"}),
        Tags=tag,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=exec_role), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("svc.py", _HANDLER)
    fn = ctx.unique_name("sim2real-denyrp-fn-")
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="svc.handler", Role=exec_arn,
                Code={"ZipFile": buf.getvalue()}, MemorySize=128, Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created execution role is refused until IAM makes it assumable.
            if exc.response["Error"].get("Message") != _ROLE_NOT_READY or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )

    caller_role = ctx.unique_name("sim2real-denyrp-caller-")
    caller_arn = iam.create_role(
        RoleName=caller_role, Tags=tag,
        AssumeRolePolicyDocument=_trust({"AWS": f"arn:aws:iam::{ctx.account}:root"}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=caller_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=caller_role, PolicyName="invoke-one-function",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=caller_role, PolicyName="invoke-one-function"),
        "NoSuchEntity",
    ))

    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            assumed = sts.assume_role(RoleArn=caller_arn, RoleSessionName="denyrp")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # the new trust policy propagates
    session_arn = assumed["AssumedRoleUser"]["Arn"]
    c = assumed["Credentials"]
    invoker = ctx.client("lambda", creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    })

    served = _until(lambda: _invoke(invoker, fn, "allowed"), want_denied=False)
    assert served == {"echo": "allowed"}, f"the identity-allowed invoke returned {served!r}"

    lam.put_resource_policy(ResourceArn=fn_arn, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyCallerInvoke",
            "Effect": "Deny",
            "Principal": {"AWS": caller_arn},
            "Action": "lambda:InvokeFunction",
            "Resource": fn_arn,
        }],
    }))
    ctx.on_cleanup(_teardown(lambda: lam.delete_resource_policy(ResourceArn=fn_arn),
                             "ResourceNotFoundException"))

    got = _until(lambda: _invoke(invoker, fn, "denied"), want_denied=True)
    assert got == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: lambda:InvokeFunction on resource: "
        f"{fn_arn} with an explicit deny in a resource-based policy",
    ), f"the denied invoke answered {got!r}"

    lam.delete_resource_policy(ResourceArn=fn_arn)
    gone = None
    try:
        lam.get_resource_policy(ResourceArn=fn_arn)
    except ClientError as exc:
        gone = exc.response["Error"]["Code"]
    assert gone == "ResourceNotFoundException", f"the deleted policy read back as {gone!r}"

    restored = _until(lambda: _invoke(invoker, fn, "again"), want_denied=False)
    assert restored == {"echo": "again"}, f"the invoke after the deny was removed returned {restored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
