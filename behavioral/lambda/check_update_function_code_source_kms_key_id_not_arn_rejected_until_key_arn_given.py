"""update-function-code-source-kms-key-id-not-arn-rejected-until-key-arn-given."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-function-code-source-kms-key-id-not-arn-rejected-until-key-arn-given'
GROUP = 'code-encryption'
SERVICES = ['lambda']

_TAG = {"sim2real": "update-code-source-kms-pattern"}
_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_SOURCE = "BUILD = {build!r}\n\ndef handler(event, context):\n    return {{'build': BUILD}}\n"


def _package(build: str) -> bytes:
    """A zip holding index.py whose handler reports ``build``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _SOURCE.format(build=build))
    return buf.getvalue()


def _b64_sha256(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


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


def _delete_function_and_wait(lam, name: str) -> None:
    """Delete the function, then read until Lambda reports it gone, so the key outlives it."""
    lam.delete_function(FunctionName=name)
    for attempt in range(20):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError(f"function {name} still readable after its delete")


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


def _settle(lam, name: str, field: str, want: str) -> dict:
    """Poll GetFunctionConfiguration until ``field`` reaches ``want``; a Failed value raises."""
    deadline = time.monotonic() + 180
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get(field) == want:
            return cfg
        if cfg.get(field) == "Failed":
            raise AssertionError(f"{field} became Failed: {cfg.get('StateReason') or cfg.get('LastUpdateStatusReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{field} never reached {want!r}; last {cfg.get(field)!r}")
        time.sleep(2)


def _invoke_build(lam, name: str) -> str:
    resp = lam.invoke(FunctionName=name, Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke failed: status {resp['StatusCode']!r}, error {resp.get('FunctionError')!r}, body {body!r}"
    )
    return body["build"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateFunctionCode refuses a SourceKMSKeyArn that is a bare key id, not an ARN, and leaves the
    deployed code serving; the same upload naming the key's ARN is accepted and then served.
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    key_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "OwningAccountAdministers", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "LambdaUsesKeyForPackages", "Effect": "Allow",
             "Principal": {"Service": "lambda.amazonaws.com"},
             "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*"},
        ],
    }
    key = kms.create_key(
        Description=ctx.unique_name("sim2real-pkgkey-"),
        Policy=json.dumps(key_policy),
        Tags=[{"TagKey": k, "TagValue": v} for k, v in _TAG.items()],
    )["KeyMetadata"]
    key_arn, key_id = key["Arn"], key["KeyId"]
    # Registered first so it runs last, after the function that used the key is gone.
    ctx.on_cleanup(_teardown(
        lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7), "NotFoundException"))

    role = ctx.unique_name("sim2real-pkgkey-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-pkgkey-fn-")
    ctx.on_cleanup(lambda f=fn: _reap_log_group(logs, f"/aws/lambda/{f}"))
    first_build = ctx.unique_name("first-")
    second_build = ctx.unique_name("second-")
    first_zip, second_zip = _package(first_build), _package(second_build)
    _create_with_role_retry(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
        Code={"ZipFile": first_zip}, Timeout=15, Tags=_TAG,
    )
    ctx.on_cleanup(_teardown(lambda f=fn: _delete_function_and_wait(lam, f), "ResourceNotFoundException"))
    before = _settle(lam, fn, "State", "Active")
    assert _invoke_build(lam, fn) == first_build, "the first package is not the one served"

    code, msg = _refusal(lambda: lam.update_function_code(
        FunctionName=fn, ZipFile=second_zip, SourceKMSKeyArn=key_id))
    expected_msg = (
        f"1 validation error detected: Value '{key_id}' at 'sourceKMSKeyArn' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: "
        "(arn:(aws[a-zA-Z-]*)?:[a-z0-9-.]+:.*)|()"
    )
    assert (code, msg) == ("ValidationException", expected_msg), (
        f"a bare key id as SourceKMSKeyArn answered {(code, msg)!r}, expected {('ValidationException', expected_msg)!r}"
    )
    after_refusal = lam.get_function_configuration(FunctionName=fn)
    assert after_refusal["CodeSha256"] == before["CodeSha256"] == _b64_sha256(first_zip), (
        f"the refused upload changed CodeSha256 from {before['CodeSha256']!r} to {after_refusal['CodeSha256']!r}"
    )
    assert after_refusal["RevisionId"] == before["RevisionId"], (
        f"the refused upload advanced RevisionId from {before['RevisionId']!r} to {after_refusal['RevisionId']!r}"
    )
    still = _invoke_build(lam, fn)
    assert still == first_build, f"after the refusal the function served {still!r}, not {first_build!r}"

    accepted = lam.update_function_code(FunctionName=fn, ZipFile=second_zip, SourceKMSKeyArn=key_arn)
    assert accepted["LastUpdateStatus"] in ("InProgress", "Successful"), (
        f"the accepted upload reported LastUpdateStatus {accepted['LastUpdateStatus']!r}"
    )
    settled = _settle(lam, fn, "LastUpdateStatus", "Successful")
    assert settled["CodeSha256"] == _b64_sha256(second_zip), (
        f"CodeSha256 {settled['CodeSha256']!r} is not the SHA-256 of the uploaded package"
    )
    got = lam.get_function(FunctionName=fn)
    assert got["Code"].get("SourceKMSKeyArn") == key_arn, (
        f"GetFunction Code.SourceKMSKeyArn is {got['Code'].get('SourceKMSKeyArn')!r}, expected the key's ARN"
    )
    served = _invoke_build(lam, fn)
    assert served == second_build, f"the package uploaded under the key served {served!r}, not {second_build!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
