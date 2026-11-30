"""attachment-scanner-verdict-sets-transcript-attachment-status."""
from __future__ import annotations

import io
import json
import time
import urllib.error
import urllib.request
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attachment-scanner-verdict-sets-transcript-attachment-status"
GROUP = "chat-attachments"
SERVICES = ["connectparticipant"]

#: An attachment scanner that turns away only the file named by a token fixed in its own code.
_SCANNER = """
REJECT = "@REJECT@"


def handler(event, context):
    name = event["File"]["FileName"]
    return {"Status": "REJECTED" if name == REJECT else "APPROVED"}
"""


@tags(
    "axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "dp:endpoint", "plane:data",
                                                                                "depends:aws-managed-policy:AWSLambdaBasicExecutionRole"
)
def run(ctx) -> None:
    """With the instance's own Lambda attached as FILE_SCANNER, GetTranscript reports each completed
    attachment with the scanner's verdict: REJECTED for the file it turns away, APPROVED for the other.
    Both names are random and the rule lives only in the function, so only its invocation decides.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/setup-attachment-scanning.html
    """
    connect = ctx.client("connect")
    cp = ctx.client("connectparticipant")
    turned_away, let_through = f"{uuid.uuid4().hex}.txt", f"{uuid.uuid4().hex}.txt"
    scanner_arn = _connect_function(ctx, _execution_role(ctx), _SCANNER.replace("@REJECT@", turned_away))
    bucket = _attachment_bucket(ctx)
    instance_id = _new_instance(ctx, connect)
    _allow_attachments(connect, instance_id, bucket)
    association = connect.create_integration_association(
        InstanceId=instance_id, IntegrationType="FILE_SCANNER", IntegrationArn=scanner_arn
    )["IntegrationAssociationId"]
    ctx.on_cleanup(
        _gone_ok(
            lambda: connect.delete_integration_association(
                InstanceId=instance_id, IntegrationAssociationId=association
            ),
            "ResourceNotFoundException",
        )
    )
    token = _join_chat(connect, cp, instance_id, _greeting_flow(ctx, connect, instance_id))

    expected = {}
    for name, verdict in ((let_through, "APPROVED"), (turned_away, "REJECTED")):
        attachment_id = _upload_file(ctx, cp, token, name, f"{name} {uuid.uuid4()}".encode())
        _complete(cp, token, attachment_id)
        expected[attachment_id] = (name, verdict)

    def verdicts(items):
        return {
            a["AttachmentId"]: (a.get("AttachmentName"), a.get("Status"))
            for i in items
            for a in (i.get("Attachments") or [])
            if a.get("AttachmentId") in expected
        }

    final = verdicts(
        _settle(
            lambda: _transcript(cp, token),
            lambda items: len(verdicts(items)) == len(expected)
            and all(s in ("APPROVED", "REJECTED") for _, s in verdicts(items).values()),
            "a final scanner verdict for both attachments",
            budget_s=180.0,
        )
    )
    assert final == expected, f"expected transcript verdicts {sorted(expected.values())!r}, got {sorted(final.values())!r}"


def _settle(read, done, what, budget_s=120.0):
    """Poll ``read`` until ``done`` holds on its value; raise naming ``what`` when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not appear within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _transcript(cp, token):
    """Every item of the chat's transcript, oldest first, across pages."""
    items, kwargs = [], {"ConnectionToken": token, "SortOrder": "ASCENDING", "MaxResults": 100}
    while True:
        page = cp.get_transcript(**kwargs)
        items.extend(page.get("Transcript", []))
        if not page.get("NextToken"):
            return items
        kwargs["NextToken"] = page["NextToken"]


def _retire_instance(connect, instance_id, budget_s=300.0):
    """Delete the instance and wait until DescribeInstance no longer finds it."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            connect.delete_instance(InstanceId=instance_id)
            break
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # A just-created instance answers InvalidRequestException until it settles.
            if code != "InvalidRequestException" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"Connect instance still present {budget_s:.0f}s after DeleteInstance")
        time.sleep(2)


def _new_instance(ctx, connect):
    """A CONNECT_MANAGED instance of this check's own, ACTIVE, deleted at the end."""
    instance_id = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-cpsc-").lower()[:45],
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(lambda iid=instance_id: _retire_instance(connect, iid))
    status = _settle(
        lambda: connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"],
        lambda s: s != "CREATION_IN_PROGRESS",
        "the instance leaving CREATION_IN_PROGRESS",
        budget_s=300.0,
    )
    assert status == "ACTIVE", f"Connect instance ended {status!r}, expected ACTIVE"
    return instance_id


def _greeting_flow(ctx, connect, instance_id):
    """A published flow that greets the customer and ends its own part; the chat stays open."""
    greet, leave = str(uuid.uuid4()), str(uuid.uuid4())
    content = {
        "Version": "2019-10-30",
        "StartAction": greet,
        "Actions": [
            {
                "Identifier": greet,
                "Type": "MessageParticipant",
                "Parameters": {"Text": "Welcome to the chat."},
                "Transitions": {"NextAction": leave, "Errors": [], "Conditions": []},
            },
            {"Identifier": leave, "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}},
        ],
    }
    return connect.create_contact_flow(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-cpsc-flow-"),
        Type="CONTACT_FLOW",
        Content=json.dumps(content),
        Tags={"sim2real": CHECK},
    )["ContactFlowId"]


def _join_chat(connect, cp, instance_id, flow_id, **chat_options):
    """Start a chat on the flow and return the customer's connection token."""
    chat = connect.start_chat_contact(
        InstanceId=instance_id,
        ContactFlowId=flow_id,
        ParticipantDetails={"DisplayName": "Customer"},
        ChatDurationInMinutes=60,
        **chat_options,
    )
    joined = cp.create_participant_connection(
        ParticipantToken=chat["ParticipantToken"], Type=["CONNECTION_CREDENTIALS"]
    )
    return joined["ConnectionCredentials"]["ConnectionToken"]


def _drain_bucket(s3, bucket):
    """Delete every object version in the bucket, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True}).get("Errors")
                if errors:
                    raise AssertionError(f"{len(errors)} attachment object(s) could not be deleted: {errors[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as err:
        if err.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _attachment_bucket(ctx):
    """A bucket of this check's own that Amazon Connect in this account may write attachments to."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cpatt-").lower()[:63]
    # S3 CreateBucket refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _drain_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "connect.amazonaws.com"},
        "Action": ["s3:PutObject", "s3:GetObject", "s3:DeleteObject"],
        "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [statement]}))
    return bucket


def _allow_attachments(connect, instance_id, bucket):
    """Store the instance's chat attachments in ``bucket`` and allow .txt files."""
    connect.associate_instance_storage_config(
        InstanceId=instance_id,
        ResourceType="ATTACHMENTS",
        StorageConfig={"StorageType": "S3", "S3Config": {"BucketName": bucket, "BucketPrefix": "chat-files"}},
    )
    connect.update_attached_files_configuration(
        InstanceId=instance_id,
        AttachmentScope="CHAT",
        ExtensionConfiguration={"AllowedExtensions": [{"Extension": "txt"}]},
        MaximumSizeLimitInBytes=1_048_576,
    )


def _begin_upload(cp, token, name, size):
    """StartAttachmentUpload, retried while the new attachment settings are still taking effect."""
    for attempt in range(20):
        try:
            return cp.start_attachment_upload(
                ContentType="text/plain",
                AttachmentSizeInBytes=size,
                AttachmentName=name,
                ClientToken=str(uuid.uuid4()),
                ConnectionToken=token,
            )
        except ClientError as err:
            if err.response["Error"]["Code"] not in ("AccessDeniedException", "ValidationException"):
                raise
            last = err
        time.sleep(min(2 ** attempt, 4))
    raise AssertionError(f"StartAttachmentUpload kept refusing after the instance allowed .txt files: {last!r}")


def _put_bytes(ctx, upload_metadata, body):
    """PUT the file body to the pre-signed upload URL; ``(HTTP status, S3 error code or "")``."""
    url, route_headers = ctx.endpoint_route(upload_metadata["Url"])
    headers = {**upload_metadata.get("HeadersToInclude", {}), **route_headers}
    request = urllib.request.Request(url, data=body, method="PUT", headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, ""
    except urllib.error.HTTPError as err:
        reply = err.read().decode(errors="replace")
        return err.code, reply.split("<Code>")[1].split("</Code>")[0] if "<Code>" in reply else reply[:80]


def _complete(cp, token, attachment_id):
    """CompleteAttachmentUpload for bytes already PUT, retried while the upload is not yet visible."""
    for attempt in range(6):
        try:
            cp.complete_attachment_upload(
                AttachmentIds=[attachment_id], ClientToken=str(uuid.uuid4()), ConnectionToken=token
            )
            return
        except ClientError as err:
            if err.response["Error"]["Code"] != "ValidationException" or attempt == 5:
                raise
        time.sleep(min(2 ** attempt, 8))


def _upload_file(ctx, cp, token, name, body):
    """Start an attachment and PUT its bytes; the attachment id once the PUT is accepted."""
    for attempt in range(6):
        started = _begin_upload(cp, token, name, len(body))
        status, code = _put_bytes(ctx, started["UploadMetadata"], body)
        if status in (200, 204):
            return started["AttachmentId"]
        # A just-configured attachment store can refuse the first pre-signed PUTs while it propagates.
        if (status, code) != (403, "AccessDenied"):
            break
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"pre-signed upload of {name} answered HTTP {status} {code}")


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


def _gone_ok(undo, *not_found):
    """A cleanup that runs ``undo`` and treats only the named not-found codes as done."""

    def run_undo():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _execution_role(ctx):
    """A role Lambda assumes, with only the managed basic-execution policy attached."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-cpfn-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(_gone_ok(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy), "NoSuchEntity"))
    return arn


def _connect_function(ctx, role_arn, source):
    """A Python function built from ``source`` that Amazon Connect in this account may invoke."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-cpfn-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("index.py", source)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": archive.getvalue()},
                Timeout=3,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as err:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if err.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(
        FunctionName=name,
        StatementId="connect-invoke",
        Action="lambda:InvokeFunction",
        Principal="connect.amazonaws.com",
        SourceAccount=ctx.account,
    )
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
