"""function-execution-role-reads-granted-secret-withheld-secret-denied."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-execution-role-reads-granted-secret-withheld-secret-denied"
GROUP = "execution-role"
SERVICES = ["lambda", "secretsmanager"]

_HANDLER = '''
import os
import boto3
from botocore.exceptions import ClientError

_SM = boto3.client("secretsmanager")


def handler(event, context):
    out = {"role_keys_present": "AWS_ACCESS_KEY_ID" in os.environ}
    for slot in ("granted", "withheld"):
        try:
            got = _SM.get_secret_value(SecretId=event[slot])
            out[slot] = {"value": got["SecretString"]}
        except ClientError as exc:
            err = exc.response["Error"]
            out[slot] = {"code": err["Code"], "message": err["Message"]}
    return out
'''

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _masked(value, *ids: str) -> str:
    """``value`` for a failure message, with ARNs and the given identifiers reduced to shapes."""
    text = re.sub(r"arn:[^\s'\"]+", "<arn>", str(value))
    for ident in ids:
        if ident:
            text = text.replace(ident, "<id>")
    return text


def _teardown(undo, *not_found: str):
    """A cleanup that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _read_policy(*arns: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
                       "Resource": list(arns)}],
    })


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("reader.py", _HANDLER)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> None:
    """Create the function, retrying while the new role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="reader.handler", Code={"ZipFile": _zip()}, Timeout=20,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.6, 15.0)
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _invoke(lam, name: str, payload: dict) -> dict:
    resp = lam.invoke(FunctionName=name, Payload=json.dumps(payload).encode())
    body = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"the reader raised: {body!r}"
    return body


def _invoke_until(lam, name: str, payload: dict, slot: str) -> dict:
    """Invoke until ``slot`` holds a value: an inline role policy takes effect eventually."""
    delay = 2.0
    body: dict = {}
    for _ in range(10):
        body = _invoke(lam, name, payload)
        if "value" in body[slot]:
            return body
        time.sleep(delay)
        delay = min(delay * 1.6, 20.0)
    raise AssertionError(f"the {slot} secret never became readable through the role: {body!r}")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Code running as a function reads only the secrets its execution role grants: the granted
    secret's value comes back, the other is refused with AccessDeniedException until granted.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sm = ctx.client("secretsmanager")

    role = ctx.unique_name("sim2real-xsvc-smread-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]

    granted_value = uuid.uuid4().hex
    withheld_value = uuid.uuid4().hex
    secrets = {}
    for slot, value in (("granted", granted_value), ("withheld", withheld_value)):
        name = ctx.unique_name(f"sim2real-xsvc-{slot}-")
        arn = sm.create_secret(
            Name=name, SecretString=value, Tags=[{"Key": "sim2real", "Value": CHECK}]
        )["ARN"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        ))
        secrets[slot] = arn

    iam.put_role_policy(RoleName=role, PolicyName="read-secrets",
                        PolicyDocument=_read_policy(secrets["granted"]))

    fn = ctx.unique_name("sim2real-xsvc-smread-")
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    body = _invoke_until(lam, fn, secrets, "granted")
    assert body["role_keys_present"] is True, f"no role credentials in the function: {body!r}"
    assert body["granted"] == {"value": granted_value}, (
        f"the granted secret read back {body['granted']!r}, not the value stored"
    )
    expected_denial = {
        "code": "AccessDeniedException",
        "message": (
            f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{fn} is not authorized to "
            f"perform: secretsmanager:GetSecretValue on resource: {secrets['withheld']} because "
            "no identity-based policy allows the secretsmanager:GetSecretValue action"
        ),
    }
    assert body["withheld"] == expected_denial, (
        f"reading the ungranted secret gave {_masked(body['withheld'], ctx.account, role, fn)}, "
        f"expected {_masked(expected_denial, ctx.account, role, fn)}"
    )

    # The refused read changed nothing: the secret still holds its value for a direct reader.
    direct = sm.get_secret_value(SecretId=secrets["withheld"])["SecretString"]
    assert direct == withheld_value, "the withheld secret's value changed after the refused read"

    iam.put_role_policy(RoleName=role, PolicyName="read-secrets",
                        PolicyDocument=_read_policy(secrets["granted"], secrets["withheld"]))
    body = _invoke_until(lam, fn, secrets, "withheld")
    assert body["withheld"] == {"value": withheld_value}, (
        f"once granted, the secret read back {body['withheld']!r}, not the value stored"
    )
    assert body["granted"] == {"value": granted_value}, (
        f"widening the policy changed the granted read to {body['granted']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
