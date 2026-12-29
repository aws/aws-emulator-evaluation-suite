"""runtime-batch-read-refuses-eleven-names."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'runtime-batch-read-refuses-eleven-names'
GROUP = 'data-plane'
SERVICES = ['cloudextensions', 'lambda', 'ssm', 'iam']

_RUNTIME_LAYER = "/aws/service/aws-cloudextensions/lambda-layer-x86_64"
_BATCH_MAX = 10

# The function signs a GetParameters request with its own credentials and sends it to the
# Parameter Store interface that the runtime layer serves inside the execution environment.
_SOURCE = '''
import json
import os
import urllib.error
import urllib.request

import botocore.session
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest

URL = "http://localhost:5333/parameterstore"


def handler(event, context):
    payload = json.dumps({"Names": event["names"]}).encode()
    request = AWSRequest(method="POST", url=URL, data=payload, headers={
        "Content-Type": "application/x-amz-json-1.1",
        "X-Amz-Target": "AmazonSSM.GetParameters"})
    frozen = botocore.session.get_session().get_credentials().get_frozen_credentials()
    SigV4Auth(frozen, "ssm", os.environ["AWS_REGION"]).add_auth(request)
    outgoing = urllib.request.Request(URL, data=payload, headers=dict(request.headers),
                                      method="POST")
    try:
        with urllib.request.urlopen(outgoing, timeout=15) as answer:
            return {"http": answer.status, "text": answer.read().decode()}
    except urllib.error.HTTPError as refused:
        return {"http": refused.code, "text": refused.read().decode()}
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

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
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", _SOURCE)
    return blob.getvalue()


def _make_function(lam, spec: dict) -> None:
    """CreateFunction, retried while Lambda cannot yet assume the newly created role."""
    for attempt in range(8):
        try:
            lam.create_function(**spec)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _remove_function(lam, name: str) -> None:
    """Delete the function and wait until a read reports it gone."""
    lam.delete_function(FunctionName=name)
    for _ in range(40):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {name} could still be read after its deletion")


def _remove_role(iam, name: str) -> None:
    """Drop the inline policy when it was attached, then the role."""
    try:
        iam.delete_role_policy(RoleName=name, PolicyName="extension-reads")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=name)


def _batch(lam, fn: str, names: list[str]) -> dict:
    reply = lam.invoke(FunctionName=fn, Payload=json.dumps({"names": names}).encode())
    body = json.loads(reply["Payload"].read())
    assert "FunctionError" not in reply, f"the function failed: {body!r}"
    return body


def _served_batch(lam, fn: str, names: list[str]) -> dict:
    """The batch answer, retried while the new role's permissions are still propagating."""
    for attempt in range(8):
        answer = _batch(lam, fn, names)
        if answer["http"] != 400 or "AccessDenied" not in answer["text"] or attempt == 7:
            return answer
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The runtime's Parameter Store interface serves a batch read of ten names in full and
    refuses one of eleven names with a validation error, serving none of the values.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParameters.html
    """
    cx = ctx.client("cloudextensions")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    tree = "/" + ctx.unique_name("sim2real-behav-cxb-")
    values = {}
    for i in range(_BATCH_MAX):
        name = f"{tree}/item{i:02d}"
        values[name] = ctx.unique_name(f"batch-value-{i:02d}-")
        ssm.put_parameter(Name=name, Value=values[name], Type="String",
                          Tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_parameter(Name=n),
                                 "ParameterNotFound"))
    names = sorted(values)
    eleventh = f"{tree}/item{_BATCH_MAX:02d}"
    first_arn = ssm.get_parameter(Name=names[0])["Parameter"]["ARN"]
    tree_arn = first_arn[: first_arn.index(":parameter/") + len(":parameter")] + tree + "/*"

    role = ctx.unique_name("sim2real-behav-cxb-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[a-z-]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of {len(role_arn)} characters not naming role {role}")
    iam.put_role_policy(RoleName=role, PolicyName="extension-reads", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "cloudextensions:SyncState", "Resource": "*"},
            {"Effect": "Allow", "Action": "ssm:GetParameters", "Resource": tree_arn}]}))

    profile = ctx.unique_name("sim2real-cxb-")
    made = cx.create_profile(name=profile, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cx.delete_profile(identifier=made["id"]),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10,63}", made["id"]), (
        f"CreateProfile returned an id of {len(made['id'])} characters off ^[a-z0-9]{{10,63}}$")
    cx.create_profile_entry(profileIdentifier=made["id"], extensionIdentifier="aws:parameterstore",
                            approve=["parameterStoreRead"])

    layer = ssm.get_parameter(Name=_RUNTIME_LAYER)["Parameter"]["Value"]
    fn = ctx.unique_name("sim2real-behav-cxb-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _make_function(lam, {
        "FunctionName": fn, "Runtime": "python3.12", "Handler": "app.handler",
        "Role": role_arn, "Code": {"ZipFile": _package()}, "Layers": [layer],
        "Timeout": 30, "MemorySize": 256, "Architectures": ["x86_64"],
        "Environment": {"Variables": {"AWS_CLOUDEXTENSIONS_PROFILE": profile}},
        "Tags": {"sim2real": CHECK}})
    ctx.on_cleanup(_teardown(lambda: _remove_function(lam, fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    full = _served_batch(lam, fn, names)
    assert full["http"] == 200, f"a batch of {_BATCH_MAX} names was answered {full!r}"
    served = json.loads(full["text"])
    got = {p["Name"]: p["Value"] for p in served["Parameters"]}
    assert got == values, f"the batch of {_BATCH_MAX} served {got!r}, expected {values!r}"
    assert served["InvalidParameters"] == [], (
        f"the batch named {served['InvalidParameters']!r} as invalid")

    over = _batch(lam, fn, names + [eleventh])
    assert over["http"] == 400, f"a batch of {_BATCH_MAX + 1} names was answered {over!r}"
    for value in values.values():
        assert value not in over["text"], f"the refused batch carried a value: {over['text']!r}"
    refusal = json.loads(over["text"])
    listed = ", ".join(names + [eleventh])
    expected = {
        "__type": "ValidationException",
        "message": f"1 validation error detected: Value '[{listed}]' at 'names' failed to satisfy"
                   f" constraint: Member must have length less than or equal to {_BATCH_MAX}"}
    assert refusal == expected, f"the refusal of {_BATCH_MAX + 1} names was {refusal!r}"

    direct = ssm.get_parameters(Names=names)["Parameters"]
    assert {p["Name"]: p["Value"] for p in direct} == values, (
        f"Parameter Store itself now holds {direct!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
