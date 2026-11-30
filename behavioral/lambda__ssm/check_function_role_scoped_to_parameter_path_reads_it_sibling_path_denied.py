"""function-role-scoped-to-parameter-path-reads-it-sibling-path-denied."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-role-scoped-to-parameter-path-reads-it-sibling-path-denied"
GROUP = "execution-role"
SERVICES = ["lambda", "ssm"]

_HANDLER = '''
import boto3
from botocore.exceptions import ClientError

_SSM = boto3.client("ssm")


def _one(name):
    try:
        return {"value": _SSM.get_parameter(Name=name)["Parameter"]["Value"]}
    except ClientError as exc:
        err = exc.response["Error"]
        return {"code": err["Code"], "message": err["Message"]}


def handler(event, context):
    listed = {}
    try:
        for page in _SSM.get_paginator("get_parameters_by_path").paginate(
            Path=event["granted_path"], Recursive=True
        ):
            for p in page["Parameters"]:
                listed[p["Name"]] = p["Value"]
        by_path = {"parameters": listed}
    except ClientError as exc:
        by_path = {"code": exc.response["Error"]["Code"]}
    return {"by_path": by_path, "inside": _one(event["inside"]),
            "sibling": _one(event["sibling"])}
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


def _path_policy(prefix: str, *paths: str) -> str:
    resources = []
    for path in paths:
        resources += [f"{prefix}{path}", f"{prefix}{path}/*"]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["ssm:GetParameter", "ssm:GetParametersByPath"],
                       "Resource": resources}],
    })


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("params.py", _HANDLER)
    return buf.getvalue()


def _new_function(lam, name: str, role_arn: str) -> None:
    """Create the function, retrying while Lambda cannot yet assume the fresh role."""
    pause = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="params.handler", Code={"ZipFile": _package()}, Timeout=20,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.6, 15.0)
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _call(lam, name: str, event: dict) -> dict:
    resp = lam.invoke(FunctionName=name, Payload=json.dumps(event).encode())
    out = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"the parameter reader raised: {out!r}"
    return out


def _call_until(lam, name: str, event: dict, ready) -> dict:
    """Invoke until ``ready(out)``: an inline role policy takes effect eventually."""
    pause = 2.0
    out: dict = {}
    for _ in range(10):
        out = _call(lam, name, event)
        if ready(out):
            return out
        time.sleep(pause)
        pause = min(pause * 1.6, 20.0)
    raise AssertionError(f"the role's parameter reads never took effect: {out!r}")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A function whose role allows one parameter path reads and lists exactly that hierarchy,
    while GetParameter on a sibling path is refused with AccessDeniedException until granted.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    ssm = ctx.client("ssm")

    role = ctx.unique_name("sim2real-xsvc-ssmpath-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    prefix = f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:parameter"

    root = "/" + ctx.unique_name("sim2real-xsvc-")
    granted_path = f"{root}/service"
    withheld_path = f"{root}/service-admin"
    values = {
        f"{granted_path}/db/host": f"db-{uuid.uuid4().hex[:12]}.internal.example.com",
        f"{granted_path}/db/port": "5432",
        f"{granted_path}/mode": uuid.uuid4().hex,
        f"{withheld_path}/token": uuid.uuid4().hex,
    }
    for name, value in values.items():
        ssm.put_parameter(Name=name, Value=value, Type="String",
                          Tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_parameter(Name=n),
                                 "ParameterNotFound"))

    iam.put_role_policy(RoleName=role, PolicyName="read-path",
                        PolicyDocument=_path_policy(prefix, granted_path))

    fn = ctx.unique_name("sim2real-xsvc-ssmpath-")
    _new_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    sibling = f"{withheld_path}/token"
    event = {"granted_path": granted_path, "inside": f"{granted_path}/mode", "sibling": sibling}
    out = _call_until(lam, fn, event,
                      lambda o: "parameters" in o["by_path"] and "value" in o["inside"])

    under_granted = {k: v for k, v in values.items() if k.startswith(granted_path + "/")}
    assert out["by_path"]["parameters"] == under_granted, (
        f"listing {granted_path} recursively gave {sorted(out['by_path']['parameters'])!r}, "
        f"expected exactly {sorted(under_granted)!r}"
    )
    assert out["inside"] == {"value": values[f"{granted_path}/mode"]}, (
        f"GetParameter inside the granted path gave {out['inside']!r}"
    )
    expected_denial = {
        "code": "AccessDeniedException",
        "message": (
            f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{fn} is not "
            f"authorized to perform: ssm:GetParameter on resource: {prefix}{sibling} because "
            "no identity-based policy allows the ssm:GetParameter action"
        ),
    }
    assert out["sibling"] == expected_denial, (
        f"GetParameter on the sibling path gave {_masked(out['sibling'], ctx.account, role, fn)}, "
        f"expected {_masked(expected_denial, ctx.account, role, fn)}"
    )

    # The refused read left the parameter untouched for a direct reader.
    direct = ssm.get_parameter(Name=sibling)["Parameter"]
    assert (direct["Value"], direct["Version"]) == (values[sibling], 1), (
        f"the sibling parameter changed after the refused read: version {direct['Version']!r}"
    )

    iam.put_role_policy(RoleName=role, PolicyName="read-path",
                        PolicyDocument=_path_policy(prefix, granted_path, withheld_path))
    out = _call_until(lam, fn, event, lambda o: "value" in o["sibling"])
    assert out["sibling"] == {"value": values[sibling]}, (
        f"once its path was granted the sibling read gave {out['sibling']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
