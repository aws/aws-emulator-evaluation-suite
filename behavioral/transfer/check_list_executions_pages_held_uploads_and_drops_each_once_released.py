"""list-executions-pages-held-uploads-and-drops-each-once-released."""
from __future__ import annotations

import importlib.util
import io
import json
import re
import time
import zipfile

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-executions-pages-held-uploads-and-drops-each-once-released"
GROUP = "workflow-executions"
SERVICES = ["transfer"]

_FILES = {"alpha.csv": b"id,qty\n1,4\n", "bravo.csv": b"id,qty\n2,9\n"}
_STEP_TIMEOUT_S = 900
_ONLINE_WAIT_S = 600.0
_SETTLE_WAIT_S = 240.0
_RELEASE_WAIT_S = 120.0

# Identifier patterns from the service model.
_WORKFLOW_ID = r"w-[a-z0-9]{17}"
_SERVER_ID = r"s-[0-9a-f]{17}"
_CONNECTOR_ID = r"c-[0-9a-f]{17}"
_EXECUTION_ID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"

# The custom step records its callback token and returns without reporting, so the execution
# stays in progress until the caller sends SendWorkflowStepState.
_HOLD_SOURCE = """
import json
import os

import boto3

_s3 = boto3.client("s3")


def handler(event, context):
    run = event["serviceMetadata"]["executionDetails"]
    _s3.put_object(
        Bucket=os.environ["HOLD_BUCKET"],
        Key="held/" + run["executionId"] + ".json",
        Body=json.dumps({
            "executionId": run["executionId"],
            "workflowId": run["workflowId"],
            "token": event["token"],
            "key": event["fileLocation"]["key"],
        }).encode(),
    )
    return {"held": run["executionId"]}
"""


def _shaped(value, pattern: str, what: str) -> str:
    """Return ``value`` once it is a string matching ``pattern`` in full."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} {value!r} does not match {pattern}"
    )
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; backs off from 1 s to 15 s and raises at the deadline."""
    left = ctx.time_left()
    if left is not None:
        budget_s = min(budget_s, max(left - 30.0, 1.0))
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"gave up after {budget_s:.0f}s waiting for {what}; last {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _propagating(fn, *, codes: tuple[str, ...]):
    """Call ``fn`` while a just-created IAM role is not yet usable; at most 8 attempts."""
    pause = 2.0
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _keypair():
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption()
    ).decode()
    public_line = key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
    return private_pem, public_line


def _role(ctx, iam, prefix: str, principal: str, statements: list) -> tuple[str, str]:
    name = ctx.unique_name(prefix)[:64]
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
            ],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="scoped",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(
        _teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="scoped"), "NoSuchEntity"
        )
    )
    return name, arn


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise AssertionError(f"DeleteObjects left {len(errors)} object(s): {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three consecutive reads find it absent; raise past the budget."""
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
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(2.0)


def _held(s3, bucket: str) -> dict:
    """Every hold record the custom step wrote, by execution id."""
    out = {}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="held/"):
        for obj in page.get("Contents", []):
            rec = json.loads(s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read())
            out[rec["executionId"]] = rec
    return out


def _listed_by_page(tf, workflow_id: str) -> list:
    """ListExecutions pages at MaxResults=1, each as (executions, carried NextToken)."""
    pages = []
    kwargs = {"WorkflowId": workflow_id, "MaxResults": 1}
    while True:
        resp = tf.list_executions(**kwargs)
        pages.append((resp["Executions"], resp.get("NextToken")))
        if "NextToken" not in resp or len(pages) > 10:
            return pages
        kwargs["NextToken"] = resp["NextToken"]


def _send(ctx, tf, connector_id: str, path: str, remote_dir: str) -> None:
    """Send one file through the connector; a connection error is resent, at most 6 sends."""
    pause = 5.0
    for attempt in range(6):
        transfer_id = tf.start_file_transfer(
            ConnectorId=connector_id, SendFilePaths=[path], RemoteDirectoryPath=remote_dir
        )["TransferId"]
        result = _wait_for(
            ctx,
            lambda t=transfer_id: tf.list_file_transfer_results(
                ConnectorId=connector_id, TransferId=t
            )["FileTransferResults"],
            lambda rs: len(rs) == 1 and rs[0]["StatusCode"] in ("COMPLETED", "FAILED"),
            budget_s=_SETTLE_WAIT_S,
            what="the file to finish sending",
        )[0]
        if result["StatusCode"] == "COMPLETED":
            return
        if result.get("FailureCode") != "CONNECTION_ERROR" or attempt == 5:
            raise AssertionError(f"the connector failed to send a file: {result!r}")
        # poll-interval: a new server's host name resolves for the connector minutes after it is
        # online, so a resend backs off rather than repeating at once.
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _listed_ids(tf, workflow_id: str) -> set:
    return {e["ExecutionId"] for e in tf.list_executions(WorkflowId=workflow_id)["Executions"]}


def _release_all(ctx, tf, s3, bucket: str, workflow_id: str) -> None:
    """Report SUCCESS for every held step, then wait until no execution is in progress."""
    for rec in _held(s3, bucket).values():
        try:
            tf.send_workflow_step_state(
                WorkflowId=workflow_id,
                ExecutionId=rec["executionId"],
                Token=rec["token"],
                Status="SUCCESS",
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _wait_for(
        ctx,
        lambda: _listed_ids(tf, workflow_id),
        lambda ids: not ids,
        budget_s=_RELEASE_WAIT_S,
        what="every execution of the workflow to finish",
    )


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Two SFTP uploads held in a custom step are each listed exactly once across MaxResults=1
    pages of ListExecutions, with their file, user and server, and each leaves the listing once
    its step is reported SUCCESS while the other stays."""
    missing = [m for m in ("cryptography",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    tf = ctx.client("transfer")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    sm = ctx.client("secretsmanager")

    bucket = ctx.unique_name("sim2real-xfer-held-").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    objects = [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]

    fn_role_name, fn_role_arn = _role(
        ctx,
        iam,
        "sim2real-xfer-hold-fn-",
        "lambda.amazonaws.com",
        [{"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/held/*"}],
    )
    function_name = ctx.unique_name("sim2real-xfer-hold-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function_name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hold.py", _HOLD_SOURCE)
    function_arn = _propagating(
        lambda: lam.create_function(
            FunctionName=function_name,
            Runtime="python3.13",
            Role=fn_role_arn,
            Handler="hold.handler",
            Code={"ZipFile": buf.getvalue()},
            Timeout=15,
            Environment={"Variables": {"HOLD_BUCKET": bucket}},
            Tags={"sim2real": CHECK},
        ),
        codes=("InvalidParameterValueException",),
    )["FunctionArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: lam.delete_function(FunctionName=function_name), "ResourceNotFoundException"
        )
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=function_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    _, exec_role_arn = _role(
        ctx,
        iam,
        "sim2real-xfer-hold-wf-",
        "transfer.amazonaws.com",
        [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": function_arn}],
    )
    _, user_role_arn = _role(
        ctx,
        iam,
        "sim2real-xfer-hold-user-",
        "transfer.amazonaws.com",
        [{"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetObject", "s3:PutObject"],
          "Resource": objects}],
    )
    conn_role_name, conn_role_arn = _role(
        ctx,
        iam,
        "sim2real-xfer-hold-conn-",
        "transfer.amazonaws.com",
        [{"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetObject", "s3:PutObject"],
          "Resource": objects}],
    )

    workflow_id = tf.create_workflow(
        Description="sim2real held custom step",
        Steps=[
            {
                "Type": "CUSTOM",
                "CustomStepDetails": {
                    "Name": "hold",
                    "Target": function_arn,
                    "TimeoutSeconds": _STEP_TIMEOUT_S,
                    "SourceFileLocation": "${original.file}",
                },
            }
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WorkflowId"]
    ctx.on_cleanup(
        _teardown(lambda: tf.delete_workflow(WorkflowId=workflow_id), "ResourceNotFoundException")
    )
    _shaped(workflow_id, _WORKFLOW_ID, "CreateWorkflow returned WorkflowId")

    host_private, host_public = _keypair()
    server_id = _propagating(
        lambda: tf.create_server(
            Protocols=["SFTP"],
            IdentityProviderType="SERVICE_MANAGED",
            EndpointType="PUBLIC",
            HostKey=host_private,
            WorkflowDetails={
                "OnUpload": [{"WorkflowId": workflow_id, "ExecutionRole": exec_role_arn}]
            },
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        ),
        codes=("InvalidRequestException",),
    )["ServerId"]
    ctx.on_cleanup(
        _teardown(lambda: tf.delete_server(ServerId=server_id), "ResourceNotFoundException")
    )
    _shaped(server_id, _SERVER_ID, "CreateServer returned ServerId")

    user_private, user_public = _keypair()
    username = ctx.unique_name("sim2realheld").replace("-", "")[:32]
    _propagating(
        lambda: tf.create_user(
            ServerId=server_id,
            UserName=username,
            Role=user_role_arn,
            HomeDirectoryType="PATH",
            HomeDirectory=f"/{bucket}",
            SshPublicKeyBody=user_public,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        ),
        codes=("InvalidRequestException",),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: tf.delete_user(ServerId=server_id, UserName=username),
            "ResourceNotFoundException",
        )
    )

    # Registered after the workflow and server, so it runs before either is deleted.
    ctx.on_cleanup(lambda: _release_all(ctx, tf, s3, bucket, workflow_id))

    secret_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-xfer-hold-key-"),
        SecretString=json.dumps({"Username": username, "PrivateKey": user_private}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(
        _teardown(
            lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )
    iam.put_role_policy(
        RoleName=conn_role_name,
        PolicyName="read-key",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn}
            ],
        }),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=conn_role_name, PolicyName="read-key"),
            "NoSuchEntity",
        )
    )

    for name, body in _FILES.items():
        s3.put_object(Bucket=bucket, Key=f"outbound/{name}", Body=body)

    _wait_for(
        ctx,
        lambda: tf.describe_server(ServerId=server_id)["Server"]["State"],
        lambda state: state == "ONLINE",
        budget_s=_ONLINE_WAIT_S,
        what="the server to come online",
    )

    connector_id = _propagating(
        lambda: tf.create_connector(
            Url=f"sftp://{server_id}.server.transfer.{ctx.region}.amazonaws.com",
            AccessRole=conn_role_arn,
            SftpConfig={"UserSecretId": secret_arn, "TrustedHostKeys": [host_public]},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        ),
        codes=("InvalidRequestException",),
    )["ConnectorId"]
    ctx.on_cleanup(
        _teardown(
            lambda: tf.delete_connector(ConnectorId=connector_id), "ResourceNotFoundException"
        )
    )
    _shaped(connector_id, _CONNECTOR_ID, "CreateConnector returned ConnectorId")

    # A new server's host name takes a while to resolve and accept connections.
    probe = _wait_for(
        ctx,
        lambda: tf.test_connection(ConnectorId=connector_id),
        lambda r: r["Status"] == "OK",
        budget_s=_SETTLE_WAIT_S,
        what="the connector to reach the server",
    )
    assert probe["Status"] == "OK", f"the connector could not reach the server: {probe!r}"

    for name in _FILES:
        _send(ctx, tf, connector_id, f"/{bucket}/outbound/{name}", f"/{bucket}/inbound")

    expected_keys = {f"inbound/{name}" for name in _FILES}
    held = _wait_for(
        ctx,
        lambda: _held(s3, bucket),
        lambda recs: len(recs) == len(_FILES),
        budget_s=_SETTLE_WAIT_S,
        what="the custom step to hold both uploads",
    )
    for execution_id in held:
        _shaped(execution_id, _EXECUTION_ID, "the custom step was handed executionId")
    assert {r["key"] for r in held.values()} == expected_keys, (
        f"the held executions processed keys {sorted(r['key'] for r in held.values())!r}, "
        f"expected {sorted(expected_keys)!r}"
    )
    assert {r["workflowId"] for r in held.values()} == {workflow_id}, (
        f"a held execution names another workflow: {sorted(r['workflowId'] for r in held.values())!r}"
    )

    _wait_for(
        ctx,
        lambda: _listed_ids(tf, workflow_id),
        lambda ids: ids == set(held),
        budget_s=_SETTLE_WAIT_S,
        what="both held executions to be listed",
    )

    pages = _listed_by_page(tf, workflow_id)
    assert all(len(items) <= 1 for items, _ in pages), (
        f"MaxResults=1 returned pages of sizes {[len(items) for items, _ in pages]!r}"
    )
    assert pages[0][1], f"the first of two executions came back with no NextToken: {pages[0]!r}"
    assert pages[-1][1] is None, f"the listing never ended: last page {pages[-1]!r}"
    listed = [e for items, _ in pages for e in items]
    listed_ids = [
        _shaped(e.get("ExecutionId"), _EXECUTION_ID, "ListExecutions listed ExecutionId")
        for e in listed
    ]
    assert sorted(listed_ids) == sorted(held), (
        f"paging listed {len(listed_ids)} execution(s), {len(set(listed_ids))} distinct, "
        f"expected each of the {len(held)} held executions exactly once"
    )
    for entry in listed:
        rec = held[entry["ExecutionId"]]
        assert entry["Status"] == "IN_PROGRESS", (
            f"a held execution is listed with Status {entry['Status']!r}, expected 'IN_PROGRESS'"
        )
        location = entry["InitialFileLocation"]["S3FileLocation"]
        assert (location["Bucket"], location["Key"]) == (bucket, rec["key"]), (
            f"a listed execution names file {location.get('Key')!r} in a bucket "
            f"{'matching' if location.get('Bucket') == bucket else 'not matching'} the upload, "
            f"expected {rec['key']!r}"
        )
        user = entry["ServiceMetadata"]["UserDetails"]
        assert (user["UserName"], user["ServerId"]) == (username, server_id), (
            "a listed execution names a different user or server than the one that uploaded: "
            f"user matches={user.get('UserName') == username}, "
            f"server matches={user.get('ServerId') == server_id}"
        )

    first, second = sorted(held)
    described = tf.describe_execution(WorkflowId=workflow_id, ExecutionId=first)["Execution"]
    assert described["Status"] == "IN_PROGRESS", (
        f"DescribeExecution reports a held execution as {described['Status']!r}"
    )
    assert described["ExecutionRole"] == exec_role_arn, (
        "DescribeExecution names an execution role other than the one the server's OnUpload set"
    )

    tf.send_workflow_step_state(
        WorkflowId=workflow_id, ExecutionId=first, Token=held[first]["token"], Status="SUCCESS"
    )
    remaining = _wait_for(
        ctx,
        lambda: _listed_ids(tf, workflow_id),
        lambda ids: first not in ids,
        budget_s=_RELEASE_WAIT_S,
        what="the released execution to leave the listing",
    )
    assert remaining == {second}, (
        f"after releasing one execution the listing holds {len(remaining)} execution(s), "
        f"second still listed={second in remaining}; expected only the unreleased one"
    )

    tf.send_workflow_step_state(
        WorkflowId=workflow_id, ExecutionId=second, Token=held[second]["token"], Status="SUCCESS"
    )
    _wait_for(
        ctx,
        lambda: _listed_ids(tf, workflow_id),
        lambda ids: not ids,
        budget_s=_RELEASE_WAIT_S,
        what="the second released execution to leave the listing",
    )
    final = tf.list_executions(WorkflowId=workflow_id, MaxResults=1)
    assert final["Executions"] == [] and "NextToken" not in final, (
        f"with no execution in progress ListExecutions answered {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
