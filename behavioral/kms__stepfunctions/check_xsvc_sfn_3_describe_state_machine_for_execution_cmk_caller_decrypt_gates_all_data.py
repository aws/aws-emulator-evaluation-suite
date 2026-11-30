"""xsvc-sfn-3-describe-state-machine-for-execution-cmk-caller-decrypt-gates-all-data."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "xsvc-sfn-3-describe-state-machine-for-execution-cmk-caller-decrypt-gates-all-data"
GROUP = "cmk_encryption"
SERVICES = ["kms", "stepfunctions"]

# The KMS denial ends with the request id and the SDK attempt count; those are the only parts
# that vary per call.
_REQUEST_ID = re.compile(r"Request ID: [0-9A-Za-z-]+")
_ATTEMPTS = re.compile(r"SDK Attempt Count: [0-9]+")


def _stable(message: str | None) -> str | None:
    if message is None:
        return None
    return _ATTEMPTS.sub("SDK Attempt Count: <n>", _REQUEST_ID.sub("Request ID: <request-id>", message))


@tags("axis:rejection", "plane:control", "cap:c3", "cap:c4", "concern:negative-classes")
def run(ctx) -> None:
    """DescribeStateMachineForExecution on a CMK execution requires the CALLER to hold
    kms:Decrypt for includedData=ALL_DATA (else KmsAccessDeniedException), METADATA_ONLY
    succeeds without it, and revoking a caller's decrypt grant reinstates the same denial.
    """
    sfn = ctx.client("stepfunctions")
    sts = ctx.client("sts")
    iam = ctx.client("iam")
    key = _key(ctx)
    _n, exec_role = _exec_role(ctx, key["Arn"])
    sm_arn = _state_machine(ctx, exec_role, key["Arn"])
    exec_arn = _start(ctx, sm_arn)
    final = _wait_terminal(ctx, exec_arn)
    assert final["status"] == "SUCCEEDED", (
        f"control: the CMK execution must SUCCEED before being described; got {final['status']!r}")

    # Positive control: the account's own (privileged) identity reads ALL_DATA with the real
    # definition.
    full = sfn.describe_state_machine_for_execution(executionArn=exec_arn, includedData="ALL_DATA")
    assert json.loads(full["definition"]).get("StartAt") == "P", (
        f"control: ALL_DATA for a privileged caller must return the real definition; "
        f"got {full['definition']!r}")

    caller_name, caller_arn = _caller_role(ctx, sts)
    caller_creds = _assume_role_with_retry(sts, caller_arn)
    caller_sfn = ctx.client("stepfunctions", creds={
        "aws_access_key_id": caller_creds["AccessKeyId"],
        "aws_secret_access_key": caller_creds["SecretAccessKey"],
        "aws_session_token": caller_creds["SessionToken"],
    })

    # Phase 1: the caller has states:DescribeStateMachineForExecution but no KMS permission.
    code, message = _error(
        lambda: caller_sfn.describe_state_machine_for_execution(
            executionArn=exec_arn, includedData="ALL_DATA"))
    assert code == "KmsAccessDeniedException", (
        f"ALL_DATA for a caller without kms:Decrypt must raise KmsAccessDeniedException; "
        f"got {code!r} ({message!r})")
    expected = _access_denied_message(ctx, caller_name, key["Arn"])
    assert _stable(message) == expected, f"expected message {expected!r}, got {message!r}"

    meta = caller_sfn.describe_state_machine_for_execution(
        executionArn=exec_arn, includedData="METADATA_ONLY")
    assert meta["definition"] == "{}", (
        f"METADATA_ONLY for the same caller must elide the definition to '{{}}' rather than "
        f"requiring decrypt; got {meta['definition']!r}")
    assert meta["stateMachineArn"] == sm_arn, (
        f"METADATA_ONLY must still report the execution's state machine; "
        f"got {meta.get('stateMachineArn')!r}")

    # Phase 2: granting the caller kms:Decrypt makes the identical ALL_DATA call succeed, so
    # phase 1's denial was the missing permission, not something else about the caller or call.
    _grant_decrypt(ctx, caller_name, key["Arn"])
    granted = _retry_until(
        lambda: caller_sfn.describe_state_machine_for_execution(
            executionArn=exec_arn, includedData="ALL_DATA"),
        "KmsAccessDeniedException")
    assert json.loads(granted["definition"]).get("StartAt") == "P", (
        f"control: ALL_DATA must succeed once the caller holds kms:Decrypt; "
        f"got {granted['definition']!r}")

    # Phase 3: revoking that grant reinstates the identical denial.
    iam.delete_role_policy(RoleName=caller_name, PolicyName="decrypt")
    code2, message2 = _retry_error_until(
        lambda: caller_sfn.describe_state_machine_for_execution(
            executionArn=exec_arn, includedData="ALL_DATA"),
        want_code="KmsAccessDeniedException")
    assert code2 == "KmsAccessDeniedException", (
        f"revoking the caller's kms:Decrypt grant must reinstate KmsAccessDeniedException on "
        f"ALL_DATA; got {code2!r} ({message2!r})")
    expected2 = _access_denied_message(ctx, caller_name, key["Arn"])
    assert _stable(message2) == expected2, f"expected message {expected2!r}, got {message2!r}"


_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

_DEFINITION = json.dumps({"StartAt": "P", "States": {"P": {"Type": "Pass", "End": True}}})

_REUSE_S = 60
_SESSION_NAME = "sim2real-xsvc-sfn3-dsmfe-session"


def _key(ctx) -> dict:
    kms = ctx.client("kms")
    meta = kms.create_key(
        Description=f"sim2real-xsvc-sfn3 {CHECK[:200]}",
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK[:250]}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=meta["KeyId"], PendingWindowInDays=7))
    return meta


def _exec_role(ctx, key_arn: str) -> tuple[str, str]:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-sfn3-kms-")[:64]
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST, Path="/sim2real/",
        Description="sim2real-xsvc: sfn CMK execution role",
        Tags=[{"Key": "sim2real", "Value": CHECK[:250]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.put_role_policy(
        RoleName=name, PolicyName="kms",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
             "Resource": key_arn}]}),
    )
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="kms"))
    return name, arn


def _caller_role(ctx, sts) -> tuple[str, str]:
    """A role this check's own caller can assume, holding
    states:DescribeStateMachineForExecution but no KMS permission at first."""
    iam = ctx.client("iam")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    })
    name = ctx.unique_name("sim2real-xsvc-sfn3-dsmfe-")[:64]
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=trust, Path="/sim2real/",
        Description="sim2real-xsvc: sfn DescribeStateMachineForExecution caller",
        Tags=[{"Key": "sim2real", "Value": CHECK[:250]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.put_role_policy(
        RoleName=name, PolicyName="describe",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "states:DescribeStateMachineForExecution",
             "Resource": "*"}]}),
    )
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="describe"))
    return name, arn


def _grant_decrypt(ctx, role_name: str, key_arn: str) -> None:
    iam = ctx.client("iam")
    iam.put_role_policy(
        RoleName=role_name, PolicyName="decrypt",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arn}]}),
    )
    ctx.on_cleanup(lambda: _ignore(lambda: iam.delete_role_policy(RoleName=role_name,
                                                                   PolicyName="decrypt")))


def _ignore(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _assume_role_with_retry(sts, role_arn: str, timeout_s: float = 60.0, interval_s: float = 3.0) -> dict:
    deadline = time.monotonic() + timeout_s
    last_exc: ClientError | None = None
    while time.monotonic() < deadline:
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION_NAME)["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException"):
                raise
            last_exc = exc
            time.sleep(interval_s)
    raise AssertionError(f"AssumeRole still denied after {timeout_s}s: {last_exc}")


def _retry_until(fn, retry_code: str, timeout_s: float = 300.0, interval_s: float = 5.0):
    """Retry fn() while it raises retry_code (IAM propagation of a newly granted permission)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code:
                raise
            last = exc
            time.sleep(interval_s)
    raise AssertionError(f"still {retry_code} after {timeout_s}s: {last}")


def _retry_error_until(fn, want_code: str, timeout_s: float = 300.0, interval_s: float = 5.0):
    """Retry fn() while it SUCCEEDS (IAM propagation of a just-revoked permission), returning
    the (code, message) once it fails with want_code."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != want_code:
                raise AssertionError(
                    f"expected {want_code!r} or success while revoking, got {code!r}") from exc
            return code, exc.response["Error"].get("Message")
        time.sleep(interval_s)
    raise AssertionError(f"the call still succeeds {timeout_s}s after revoking the grant")


def _state_machine(ctx, role_arn: str, key_arn: str) -> str:
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-xsvc-sfn3-kms-")[:80]
    deadline = time.monotonic() + 120.0
    last = None
    while time.monotonic() < deadline:
        try:
            arn = sfn.create_state_machine(
                name=name, definition=_DEFINITION, roleArn=role_arn, type="STANDARD",
                encryptionConfiguration={
                    "type": "CUSTOMER_MANAGED_KMS_KEY", "kmsKeyId": key_arn,
                    "kmsDataKeyReusePeriodSeconds": _REUSE_S,
                },
                tags=[{"key": "sim2real", "value": CHECK[:250]}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            last = exc
            time.sleep(5.0)
            continue
        ctx.on_cleanup(lambda a=arn: _delete_state_machine(sfn, a))
        return arn
    raise AssertionError(f"CreateStateMachine still AccessDenied after 120s: {last}")


def _start(ctx, sm_arn: str) -> str:
    """StartExecution, retrying only KmsAccessDeniedException while the execution role's trust
    propagates."""
    sfn = ctx.client("stepfunctions")
    deadline = time.monotonic() + 150.0
    last = None
    while time.monotonic() < deadline:
        try:
            arn = sfn.start_execution(stateMachineArn=sm_arn, input="{}")["executionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "KmsAccessDeniedException":
                raise
            last = exc
            time.sleep(4.0)
            continue
        ctx.on_cleanup(lambda: _stop_if_running(sfn, arn))
        return arn
    raise AssertionError(f"StartExecution still KmsAccessDenied after 150s: {last}")


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _wait_terminal(ctx, arn: str) -> dict:
    sfn = ctx.client("stepfunctions")
    deadline = time.monotonic() + 60.0
    last = None
    while time.monotonic() < deadline:
        last = sfn.describe_execution(executionArn=arn)
        if last["status"] != "RUNNING":
            return last
        time.sleep(2.0)
    raise AssertionError(f"execution {arn} still RUNNING after 60s (a single Pass): {last!r}")


def _access_denied_message(ctx, caller_role: str, key_arn: str) -> str:
    """The exact IAM-style text KMS returns when the caller lacks kms:Decrypt on the key,
    request id and attempt count masked."""
    caller = f"arn:aws:sts::{ctx.account}:assumed-role/{caller_role}/{_SESSION_NAME}"
    return (
        f"User: {caller} is not authorized to perform: kms:Decrypt on resource: {key_arn} "
        f"because no identity-based policy allows the kms:Decrypt action "
        "(Service: Kms, Status Code: 400, Request ID: <request-id>) (SDK Attempt Count: <n>)"
    )


def _error(fn) -> tuple[str, str | None]:
    """(code, message) of the ClientError fn raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _delete_state_machine(sfn, arn: str, timeout_s: float = 300.0) -> None:
    """Delete a state machine, then poll until DescribeStateMachine no longer finds it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            # The service deletes in the background, still using the key.
            sfn.describe_state_machine(stateMachineArn=arn, includedData="METADATA_ONLY")
        except sfn.exceptions.StateMachineDoesNotExist:
            return
        time.sleep(2.0)
    raise AssertionError(f"state machine {arn} still exists {timeout_s}s after DeleteStateMachine")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
