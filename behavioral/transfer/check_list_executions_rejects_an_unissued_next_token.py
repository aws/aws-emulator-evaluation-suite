"""list-executions-rejects-an-unissued-next-token."""
from __future__ import annotations

import importlib.util
import base64
import io
import json
import re
import time
import zipfile

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-executions-rejects-an-unissued-next-token"
GROUP = "pagination-rejection"
SERVICES = ["transfer"]

# Shaped like an opaque continuation token, but no ListExecutions call ever returned it.
_UNISSUED_TOKEN = base64.b64encode(
    json.dumps({"page": 2, "after": "00000000-0000-0000-0000-000000000000"}).encode()
).decode()
_REFUSAL = ("InvalidNextTokenException", "Invalid nextToken")

_UPLOADS = {"north.txt": b"lot 7 north\n", "south.txt": b"lot 7 south\n"}

# Identifier patterns from the service model.
_WORKFLOW_ID = r"w-[a-z0-9]{17}"
_SERVER_ID = r"s-[0-9a-f]{17}"
_CONNECTOR_ID = r"c-[0-9a-f]{17}"
_EXECUTION_ID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"

# The step function parks each execution: it stores the callback token and never reports back.
_PARK_SOURCE = """
import json
import os

import boto3

s3 = boto3.client("s3")


def handler(event, context):
    details = event["serviceMetadata"]["executionDetails"]
    s3.put_object(
        Bucket=os.environ["PARK_BUCKET"],
        Key="parked/" + details["executionId"],
        Body=json.dumps({"id": details["executionId"], "token": event["token"]}).encode(),
    )
    return {}
"""


def _match(value, pattern: str, what: str) -> str:
    """``value`` itself, after asserting it is a string wholly matching ``pattern``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} {value!r} is not of the form {pattern}"
    )
    return value


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _undo(action, *gone_codes: str):
    """Cleanup callable for ``action``; only ``gone_codes`` mean it was already deleted."""

    def run_it() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _until(ctx, read, ok, *, limit_s: float, label: str):
    """Re-read until ``ok(value)``, backing off 1 s to 15 s; raises with the last value."""
    remaining = ctx.time_left()
    if remaining is not None:
        limit_s = min(limit_s, max(remaining - 30.0, 1.0))
    stop_at = time.monotonic() + limit_s
    gap = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= stop_at:
            raise AssertionError(f"no {label} within {limit_s:.0f}s; last read {value!r}")
        time.sleep(gap)
        gap = min(gap * 2, 15.0)


def _while_role_settles(call, codes: tuple[str, ...]):
    """Run ``call``, retrying a fresh role's not-yet-usable error; at most 8 attempts."""
    gap = 2.0
    for attempt in range(1, 9):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 8:
                raise
        time.sleep(gap)
        gap = min(gap * 2, 20.0)
    raise AssertionError("retry loop fell through")


def _ssh_pair() -> tuple[str, str]:
    """(PEM private key, OpenSSH public line) of a fresh RSA key."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption())
    line = key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
    return pem.decode(), line.decode()


def _service_role(ctx, iam, stem: str, service: str, allow: list) -> tuple[str, str]:
    """A role ``service`` may assume with ``allow`` inline; both deletes are registered."""
    role_name = ctx.unique_name(stem)[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="grants",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": allow}),
    )
    ctx.on_cleanup(
        _undo(
            lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="grants"),
            "NoSuchEntity",
        )
    )
    return role_name, role_arn


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": item["Key"]} for item in page.get("Contents", [])]
        if batch:
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch}).get("Errors")
            if failed:
                raise AssertionError(f"{len(failed)} object(s) survived DeleteObjects: {failed[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _remove_log_group(logs, group: str, *, quiet_reads: int = 3, limit_s: float = 120.0) -> None:
    """Delete ``group`` until it is absent on three reads in a row; raise past ``limit_s``."""
    stop_at = time.monotonic() + limit_s
    quiet = 0
    while quiet < quiet_reads:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < quiet_reads:
            if time.monotonic() > stop_at:
                raise AssertionError(f"log group {group} still exists after {limit_s}s")
            time.sleep(2.0)


def _parked(s3, bucket: str) -> dict:
    """Callback token of every parked execution, by execution id."""
    tokens = {}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="parked/"):
        for item in page.get("Contents", []):
            body = json.loads(s3.get_object(Bucket=bucket, Key=item["Key"])["Body"].read())
            tokens[body["id"]] = body["token"]
    return tokens


def _in_progress(tf, workflow_id: str) -> set:
    return {e["ExecutionId"] for e in tf.list_executions(WorkflowId=workflow_id)["Executions"]}


def _push(ctx, tf, connector_id: str, local_path: str, remote_dir: str) -> None:
    """Send one file over the connector; only a connection error is resent, 6 sends at most."""
    gap = 5.0
    for attempt in range(1, 7):
        transfer_id = tf.start_file_transfer(
            ConnectorId=connector_id, SendFilePaths=[local_path], RemoteDirectoryPath=remote_dir
        )["TransferId"]
        outcome = _until(
            ctx,
            lambda t=transfer_id: tf.list_file_transfer_results(
                ConnectorId=connector_id, TransferId=t
            )["FileTransferResults"],
            lambda rows: len(rows) == 1 and rows[0]["StatusCode"] in ("COMPLETED", "FAILED"),
            limit_s=240.0,
            label="finished send",
        )[0]
        if outcome["StatusCode"] == "COMPLETED":
            return
        if outcome.get("FailureCode") != "CONNECTION_ERROR" or attempt == 6:
            raise AssertionError(f"the connector could not send the file: {outcome!r}")
        # poll-interval: a fresh server's host name reaches the connector only after a while,
        # so each resend waits longer than the last.
        time.sleep(gap)
        gap = min(gap * 2, 60.0)


def _unpark_all(ctx, tf, s3, bucket: str, workflow_id: str) -> None:
    """Report SUCCESS for every parked step, then wait until the workflow lists none."""
    for execution_id, token in _parked(s3, bucket).items():
        try:
            tf.send_workflow_step_state(
                WorkflowId=workflow_id, ExecutionId=execution_id, Token=token, Status="SUCCESS"
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _until(
        ctx,
        lambda: _in_progress(tf, workflow_id),
        lambda ids: not ids,
        limit_s=120.0,
        label="end of every execution",
    )


def _two_pages(tf, workflow_id: str) -> tuple[dict, dict]:
    """The MaxResults=1 first page and the page its NextToken leads to."""
    head = tf.list_executions(WorkflowId=workflow_id, MaxResults=1)
    assert len(head["Executions"]) == 1 and head.get("NextToken"), (
        f"with two executions in progress the first page held {len(head['Executions'])} "
        f"and NextToken present={bool(head.get('NextToken'))}; expected 1 and True"
    )
    tail = tf.list_executions(WorkflowId=workflow_id, MaxResults=1, NextToken=head["NextToken"])
    return head, tail


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListExecutions refuses a NextToken it never issued with InvalidNextTokenException, while
    the token it did issue for the same workflow leads to the remaining in-progress execution,
    both before and after the refusal."""
    missing = [m for m in ("cryptography",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    tf = ctx.client("transfer")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    sm = ctx.client("secretsmanager")

    bucket = ctx.unique_name("sim2real-xfer-tok-").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_undo(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    _, park_role_arn = _service_role(
        ctx,
        iam,
        "sim2real-xfer-tok-fn-",
        "lambda.amazonaws.com",
        [{"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/parked/*"}],
    )
    fn_name = ctx.unique_name("sim2real-xfer-tok-")[:64]
    ctx.on_cleanup(lambda: _remove_log_group(logs, f"/aws/lambda/{fn_name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("park.py", _PARK_SOURCE)
    fn_arn = _while_role_settles(
        lambda: lam.create_function(
            FunctionName=fn_name,
            Runtime="python3.13",
            Role=park_role_arn,
            Handler="park.handler",
            Code={"ZipFile": archive.getvalue()},
            Timeout=15,
            Environment={"Variables": {"PARK_BUCKET": bucket}},
            Tags={"sim2real": CHECK},
        ),
        ("InvalidParameterValueException",),
    )["FunctionArn"]
    ctx.on_cleanup(
        _undo(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    _, run_role_arn = _service_role(
        ctx,
        iam,
        "sim2real-xfer-tok-run-",
        "transfer.amazonaws.com",
        [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}],
    )
    # One role serves both the SFTP user's home directory and the connector's reads.
    files_role_name, files_role_arn = _service_role(
        ctx,
        iam,
        "sim2real-xfer-tok-files-",
        "transfer.amazonaws.com",
        [
            {
                "Effect": "Allow",
                "Action": ["s3:ListBucket", "s3:GetObject", "s3:PutObject"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            }
        ],
    )

    workflow_id = tf.create_workflow(
        Description="sim2real parked step for token paging",
        Steps=[
            {
                "Type": "CUSTOM",
                "CustomStepDetails": {
                    "Name": "park",
                    "Target": fn_arn,
                    "TimeoutSeconds": 900,
                    "SourceFileLocation": "${original.file}",
                },
            }
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WorkflowId"]
    ctx.on_cleanup(
        _undo(lambda: tf.delete_workflow(WorkflowId=workflow_id), "ResourceNotFoundException")
    )
    _match(workflow_id, _WORKFLOW_ID, "CreateWorkflow returned WorkflowId")

    host_pem, host_line = _ssh_pair()
    server_id = _while_role_settles(
        lambda: tf.create_server(
            Protocols=["SFTP"],
            IdentityProviderType="SERVICE_MANAGED",
            EndpointType="PUBLIC",
            HostKey=host_pem,
            WorkflowDetails={"OnUpload": [{"WorkflowId": workflow_id, "ExecutionRole": run_role_arn}]},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        ),
        ("InvalidRequestException",),
    )["ServerId"]
    ctx.on_cleanup(_undo(lambda: tf.delete_server(ServerId=server_id), "ResourceNotFoundException"))
    _match(server_id, _SERVER_ID, "CreateServer returned ServerId")

    user_pem, user_line = _ssh_pair()
    user = ctx.unique_name("sim2realtok").replace("-", "")[:32]
    _while_role_settles(
        lambda: tf.create_user(
            ServerId=server_id,
            UserName=user,
            Role=files_role_arn,
            HomeDirectoryType="PATH",
            HomeDirectory=f"/{bucket}",
            SshPublicKeyBody=user_line,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        ),
        ("InvalidRequestException",),
    )
    ctx.on_cleanup(
        _undo(lambda: tf.delete_user(ServerId=server_id, UserName=user), "ResourceNotFoundException")
    )

    # Runs before the user, server and workflow deletes, which are registered earlier.
    ctx.on_cleanup(lambda: _unpark_all(ctx, tf, s3, bucket, workflow_id))

    secret_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-xfer-tok-login-"),
        SecretString=json.dumps({"Username": user, "PrivateKey": user_pem}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(
        _undo(
            lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )
    iam.put_role_policy(
        RoleName=files_role_name,
        PolicyName="login",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn}
            ],
        }),
    )
    ctx.on_cleanup(
        _undo(
            lambda: iam.delete_role_policy(RoleName=files_role_name, PolicyName="login"),
            "NoSuchEntity",
        )
    )

    for name, body in _UPLOADS.items():
        s3.put_object(Bucket=bucket, Key=f"staging/{name}", Body=body)

    _until(
        ctx,
        lambda: tf.describe_server(ServerId=server_id)["Server"]["State"],
        lambda state: state == "ONLINE",
        limit_s=600.0,
        label="ONLINE server",
    )

    connector_id = _while_role_settles(
        lambda: tf.create_connector(
            Url=f"sftp://{server_id}.server.transfer.{ctx.region}.amazonaws.com",
            AccessRole=files_role_arn,
            SftpConfig={"UserSecretId": secret_arn, "TrustedHostKeys": [host_line]},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        ),
        ("InvalidRequestException",),
    )["ConnectorId"]
    ctx.on_cleanup(
        _undo(lambda: tf.delete_connector(ConnectorId=connector_id), "ResourceNotFoundException")
    )
    _match(connector_id, _CONNECTOR_ID, "CreateConnector returned ConnectorId")

    _until(
        ctx,
        lambda: tf.test_connection(ConnectorId=connector_id),
        lambda r: r["Status"] == "OK",
        limit_s=240.0,
        label="connector reaching the server",
    )
    for name in _UPLOADS:
        _push(ctx, tf, connector_id, f"/{bucket}/staging/{name}", f"/{bucket}/landed")

    tokens = _until(
        ctx,
        lambda: _parked(s3, bucket),
        lambda found: len(found) == len(_UPLOADS),
        limit_s=240.0,
        label="two parked executions",
    )
    for execution_id in tokens:
        _match(execution_id, _EXECUTION_ID, "the custom step was handed executionId")
    _until(
        ctx,
        lambda: _in_progress(tf, workflow_id),
        lambda ids: ids == set(tokens),
        limit_s=240.0,
        label="listing of both parked executions",
    )

    # Positive control: the token ListExecutions issued leads to the other execution.
    head, tail = _two_pages(tf, workflow_id)
    first_id = _match(head["Executions"][0].get("ExecutionId"), _EXECUTION_ID, "first page lists")
    assert len(tail["Executions"]) == 1 and "NextToken" not in tail, (
        f"the issued NextToken led to {len(tail['Executions'])} execution(s), NextToken "
        f"present={'NextToken' in tail}; expected 1 and False"
    )
    second_id = _match(tail["Executions"][0].get("ExecutionId"), _EXECUTION_ID, "second page lists")
    assert {first_id, second_id} == set(tokens), (
        f"the two pages listed {len({first_id, second_id})} distinct execution(s) of the parked "
        f"ones, expected both of the {len(tokens)} parked executions"
    )

    got = _refused(
        lambda: tf.list_executions(
            WorkflowId=workflow_id, MaxResults=1, NextToken=_UNISSUED_TOKEN
        )
    )
    assert got == _REFUSAL, f"an unissued NextToken drew {got!r}, expected {_REFUSAL!r}"

    # The refusal changed nothing: a freshly issued token still leads to the other execution.
    head_after, tail_after = _two_pages(tf, workflow_id)
    paged_after = {e["ExecutionId"] for e in head_after["Executions"] + tail_after["Executions"]}
    assert paged_after == set(tokens) and "NextToken" not in tail_after, (
        f"after the refusal the two pages listed {len(paged_after)} distinct execution(s) and "
        f"NextToken present={'NextToken' in tail_after}; expected the {len(tokens)} parked and False"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
