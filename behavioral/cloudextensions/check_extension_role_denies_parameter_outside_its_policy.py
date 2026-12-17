"""extension-role-denies-parameter-outside-its-policy."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'extension-role-denies-parameter-outside-its-policy'
GROUP = 'extension-permissions'
SERVICES = ['cloudextensions']

_LAYER_PARAMETER = "/aws/service/aws-cloudextensions/lambda-layer-x86_64"

# The function reads parameters only through the extension on the runtime's local port, signing
# with its own credentials; its role carries no Parameter Store permission of its own.
_HANDLER = '''
import os
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

SSM = boto3.client(
    "ssm",
    endpoint_url="http://localhost:5333/parameterstore",
    region_name=os.environ["AWS_REGION"],
    config=Config(retries={"mode": "standard", "total_max_attempts": 2}),
)


def handler(event, context):
    try:
        got = SSM.get_parameter(Name=event["name"])["Parameter"]
        return {"value": got["Value"], "name": got["Name"], "type": got["Type"]}
    except ClientError as exc:
        meta = exc.response.get("ResponseMetadata", {})
        return {
            "code": exc.response["Error"]["Code"],
            "message": exc.response["Error"].get("Message", ""),
            "status": meta.get("HTTPStatusCode"),
        }
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 40.0) -> None:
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
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _zip_handler() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _delete_role(iam, name: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=name)


def _delete_function(lam, name: str) -> None:
    lam.delete_function(FunctionName=name)
    deadline = time.monotonic() + 60
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name} still readable 60s after its delete")
        time.sleep(2)


def _read_policy(parameter_arns: list[str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["ssm:GetParameter", "ssm:GetParameters"],
                       "Resource": parameter_arns}],
    })


def _invoke(lam, fn: str, name: str) -> dict:
    out = lam.invoke(FunctionName=fn, Payload=json.dumps({"name": name}).encode())
    payload = json.loads(out["Payload"].read())
    assert "FunctionError" not in out, f"the function raised: {payload!r}"
    return payload


def _invoke_until(lam, fn: str, name: str, pending: tuple, attempts: int = 8) -> dict:
    """Read ``name`` until its answer is none of ``pending``, the codes a new role grant gives at first.

    Until IAM propagates, the runtime cannot assume a new role (InternalFailure) or its fresh
    session is not yet recognised (UnrecognizedClientException).
    """
    delay = 2.0
    for _ in range(attempts):
        got = _invoke(lam, fn, name)
        if got.get("code") not in pending:
            return got
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    return got


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """The extension reads Parameter Store with its entry's execution role: a parameter the role
    allows is served, one it does not is refused AccessDeniedException, and the same read is served
    once the role's policy allows it.
    """
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cx = ctx.client("cloudextensions")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    prefix = "/" + ctx.unique_name("sim2real-behav-cx-")
    allowed, withheld = f"{prefix}/allowed", f"{prefix}/withheld"
    values = {allowed: ctx.unique_name("served-"), withheld: ctx.unique_name("withheld-")}
    for pname, pvalue in values.items():
        ssm.put_parameter(Name=pname, Value=pvalue, Type="String", Tags=tag)
        ctx.on_cleanup(_teardown(lambda n=pname: ssm.delete_parameter(Name=n),
                                 "ParameterNotFound"))
    arn_of = {p: f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter{p}" for p in values}

    fn = ctx.unique_name("sim2real-behav-cx-")
    fn_role = ctx.unique_name("sim2real-behav-cxfn-")
    ext_role = ctx.unique_name("sim2real-behav-cxext-")
    ext_role_arn = f"arn:aws:iam::{ctx.account}:role/{ext_role}"

    fn_role_arn = iam.create_role(
        RoleName=fn_role, Tags=tag,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, fn_role, "runtime"), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws:iam::{ctx.account}:role/{re.escape(fn_role)}", fn_role_arn), (
        f"CreateRole returned an ARN of unexpected shape: {fn_role_arn!r}"
    )
    iam.put_role_policy(RoleName=fn_role, PolicyName="runtime", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "cloudextensions:SyncState", "Resource": "*"},
            {"Effect": "Allow", "Action": ["sts:AssumeRole", "sts:TagSession"],
             "Resource": ext_role_arn},
            # The check creates the function's log group itself and the role may not, so a log
            # flush that lands after the group's delete cannot recreate it.
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}*"},
        ],
    }))

    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": fn_role_arn},
                       "Action": ["sts:AssumeRole", "sts:TagSession"]}],
    })
    delay = 2.0
    for attempt in range(8):
        try:
            iam.create_role(RoleName=ext_role, Tags=tag, AssumeRolePolicyDocument=trust)
            break
        except ClientError as exc:
            # A trust policy naming a role that IAM has not yet propagated is refused.
            if exc.response["Error"]["Code"] != "MalformedPolicyDocument" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 15.0)
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, ext_role, "read"), "NoSuchEntity"))
    iam.put_role_policy(RoleName=ext_role, PolicyName="read",
                        PolicyDocument=_read_policy([arn_of[allowed]]))

    profile = cx.create_profile(name=ctx.unique_name("sim2real-behav-cx-"),
                                tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda pid=profile["id"]: cx.delete_profile(identifier=pid),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10,63}", profile["id"]), (
        f"CreateProfile returned an id of unexpected shape: {profile['id']!r}"
    )
    entry = cx.create_profile_entry(
        profileIdentifier=profile["id"], extensionIdentifier="aws:parameterstore",
        executionRole=ext_role_arn, approve=["parameterStoreRead"],
        versionPolicy={"updateStrategy": "AUTOMATIC", "versionSelector": "1.x.x"},
        settings={"maxCacheEntries": 0},
    )
    assert re.fullmatch(r"[a-z0-9]{10,63}", entry["id"]), (
        f"CreateProfileEntry returned an id of unexpected shape: {entry['id']!r}"
    )
    assert entry["executionRole"] == ext_role_arn, (
        f"the entry holds execution role {entry['executionRole']!r}, not the one it was given"
    )

    layer = ssm.get_parameter(Name=_LAYER_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(rf"arn:aws:lambda:{ctx.region}:\d{{12}}:layer:[A-Za-z0-9_-]+:\d+", layer), (
        f"the runtime layer parameter holds {layer!r}, not a layer version ARN in this Region"
    )

    log_group = f"/aws/lambda/{fn}"
    logs.create_log_group(logGroupName=log_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _reap_log_group(logs, log_group))
    code = _zip_handler()
    delay = 2.0
    for attempt in range(8):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=fn_role_arn,
                Code={"ZipFile": code}, Layers=[layer], Timeout=30, MemorySize=256,
                Architectures=["x86_64"], Tags={"sim2real": CHECK},
                Environment={"Variables": {"AWS_CLOUDEXTENSIONS_PROFILE": profile["name"]}},
            )
            break
        except ClientError as exc:
            # A new role is refused here until IAM propagates it to Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 15.0)
    ctx.on_cleanup(_teardown(lambda: _delete_function(lam, fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    served = _invoke_until(lam, fn, allowed, ("UnrecognizedClientException", "InternalFailure"))
    assert served == {"value": values[allowed], "name": allowed, "type": "String"}, (
        f"reading the allowed parameter through the extension returned {served!r}"
    )

    direct = ssm.get_parameter(Name=withheld)["Parameter"]["Value"]
    assert direct == values[withheld], f"the withheld parameter reads {direct!r} directly"
    refused = _invoke(lam, fn, withheld)
    assert "value" not in refused, f"the extension served a parameter its role may not read: {refused!r}"
    assert refused.get("code") == "AccessDeniedException", (
        f"reading a parameter outside the role's policy answered {refused!r}"
    )
    assert refused.get("status") == 400, f"the refusal carried HTTP status {refused.get('status')!r}"
    # The message names the caller's session and the parameter's ARN between fixed parts.
    message = refused.get("message", "")
    assert (
        message.startswith("User: arn:aws:sts::")
        and " is not authorized to perform: ssm:GetParameter on resource: arn:aws:ssm:" in message
        and message.endswith(" because no identity-based policy allows the ssm:GetParameter action")
    ), f"the refusal's message did not match its template: {message!r}"

    iam.put_role_policy(RoleName=ext_role, PolicyName="read",
                        PolicyDocument=_read_policy([arn_of[allowed], arn_of[withheld]]))
    restored = _invoke_until(lam, fn, withheld, ("AccessDeniedException",))
    assert restored == {"value": values[withheld], "name": withheld, "type": "String"}, (
        f"after the role's policy allowed it, the same read returned {restored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
