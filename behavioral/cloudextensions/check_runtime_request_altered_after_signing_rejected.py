"""runtime-request-altered-after-signing-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'runtime-request-altered-after-signing-rejected'
GROUP = 'data-plane'
SERVICES = ['cloudextensions', 'lambda', 'ssm', 'iam']

_LAYER_ARN_PARAMETER = "/aws/service/aws-cloudextensions/lambda-layer-x86_64"

# Signs a Parameter Store request for one parameter name with the function's own credentials,
# then posts it to the runtime's local endpoint carrying the name the event says to send.
_FUNCTION_SOURCE = '''
import json
import os
import urllib.error
import urllib.request

import botocore.session
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest

LOCAL_URL = "http://localhost:5333/parameterstore"


def handler(event, context):
    headers = {"Content-Type": "application/x-amz-json-1.1",
               "X-Amz-Target": "AmazonSSM.GetParameter"}
    signed_body = json.dumps({"Name": event["signed_name"]}).encode()
    request = AWSRequest(method="POST", url=LOCAL_URL, data=signed_body, headers=headers)
    frozen = botocore.session.get_session().get_credentials().get_frozen_credentials()
    SigV4Auth(frozen, "ssm", os.environ["AWS_REGION"]).add_auth(request)
    sent_body = json.dumps({"Name": event["sent_name"]}).encode()
    outgoing = urllib.request.Request(LOCAL_URL, data=sent_body, headers=dict(request.headers),
                                      method="POST")
    try:
        with urllib.request.urlopen(outgoing, timeout=10) as answer:
            return {"status": answer.status, "body": answer.read().decode()}
    except urllib.error.HTTPError as refused:
        return {"status": refused.code, "body": refused.read().decode()}
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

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
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out.
    """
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
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", _FUNCTION_SOURCE)
    return raw.getvalue()


def _drop_role(iam, role_name: str) -> None:
    for policy in iam.list_role_policies(RoleName=role_name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role_name, PolicyName=policy)
    iam.delete_role(RoleName=role_name)


def _drop_function(lam, fn_name: str) -> None:
    """Delete the function and poll its read until Lambda reports it not found."""
    lam.delete_function(FunctionName=fn_name)
    for _ in range(30):
        try:
            lam.get_function_configuration(FunctionName=fn_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {fn_name} still exists after DeleteFunction")


def _launch(ctx, lam, spec: dict) -> None:
    """CreateFunction, retrying the refusal Lambda gives while a new role is not assumable."""
    for attempt in range(8):
        try:
            lam.create_function(**spec)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
            continue
        ctx.on_cleanup(_teardown(lambda n=spec["FunctionName"]: _drop_function(lam, n),
                                 "ResourceNotFoundException"))
        return


def _ask(lam, fn_name: str, event: dict) -> dict:
    answer = lam.invoke(FunctionName=fn_name, Payload=json.dumps(event).encode())
    result = json.loads(answer["Payload"].read())
    assert "FunctionError" not in answer, f"the function itself failed: {result!r}"
    return result


def _served(lam, fn_name: str, event: dict) -> dict:
    """Invoke until the runtime stops answering AccessDenied while the new role's policy spreads."""
    for attempt in range(5):
        result = _ask(lam, fn_name, event)
        if result["status"] == 200 or "AccessDenied" not in result["body"]:
            return result
        time.sleep(2 * (attempt + 1))
    return _ask(lam, fn_name, event)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The runtime's local endpoint refuses a Parameter Store request whose body changed after it
    was signed with the function's credentials, and serves the same request left unaltered.
    """
    cx = ctx.client("cloudextensions")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    name = "/" + ctx.unique_name("sim2real-behav-cxt-")
    stored = ctx.unique_name("signed-probe-")
    ssm.put_parameter(Name=name, Value=stored, Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    arn = ssm.get_parameter(Name=name)["Parameter"]["ARN"]

    role_name = ctx.unique_name("sim2real-behav-cxt-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "lambda.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="extension-runtime",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
                            {"Effect": "Allow", "Action": "cloudextensions:SyncState",
                             "Resource": "*"},
                            {"Effect": "Allow", "Action": "ssm:GetParameter", "Resource": arn}]}))

    profile_name = ctx.unique_name("sim2real-cxt-")
    profile = cx.create_profile(name=profile_name, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cx.delete_profile(identifier=profile["id"]),
                             "ResourceNotFoundException"))
    cx.create_profile_entry(profileIdentifier=profile["id"],
                            extensionIdentifier="aws:parameterstore",
                            approve=["parameterStoreRead"])
    auth = cx.get_profile(identifier=profile["id"])["extensionDefaults"][
        "interfaceDefaults"]["http"]["authentication"]
    assert auth == {"runtimeCredentials": {}}, f"a new profile's authentication is {auth!r}"

    layer_arn = ssm.get_parameter(Name=_LAYER_ARN_PARAMETER)["Parameter"]["Value"]
    fn_name = ctx.unique_name("sim2real-behav-cxt-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    _launch(ctx, lam, {
        "FunctionName": fn_name, "Runtime": "python3.12", "Handler": "app.handler",
        "Role": role_arn, "Code": {"ZipFile": _package()}, "Layers": [layer_arn],
        "Timeout": 30, "MemorySize": 256, "Architectures": ["x86_64"],
        "Environment": {"Variables": {"AWS_CLOUDEXTENSIONS_PROFILE": profile_name}},
        "Tags": {"sim2real": CHECK}})
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    control = _served(lam, fn_name, {"signed_name": name, "sent_name": name})
    assert control["status"] == 200, f"the intact signed request was answered {control!r}"

    decoy = "/" + ctx.unique_name("sim2real-behav-cxt-unwritten-")
    altered = _ask(lam, fn_name, {"signed_name": decoy, "sent_name": name})
    assert altered["status"] == 400, f"the altered request was answered {altered!r}"
    assert stored not in altered["body"], f"the altered request was served {altered!r}"
    refusal = json.loads(altered["body"])
    assert refusal["__type"] == "InvalidSignatureException", (
        f"the altered request was refused as {refusal!r}")
    assert refusal["message"] == (
        "The request signature we calculated does not match the signature you provided."
        " Check your AWS Secret Access Key and signing method."
    ), f"the altered request's refusal said {refusal['message']!r}"

    intact = _ask(lam, fn_name, {"signed_name": name, "sent_name": name})
    assert intact["status"] == 200, f"the intact signed request was answered {intact!r}"
    served = json.loads(intact["body"])["Parameter"]
    assert (served["Name"], served["Value"]) == (name, stored), (
        f"the intact request was served {served!r}, expected {name!r} = {stored!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
