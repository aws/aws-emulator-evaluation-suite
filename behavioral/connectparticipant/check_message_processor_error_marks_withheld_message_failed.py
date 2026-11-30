"""message-processor-error-marks-withheld-message-failed."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-processor-error-marks-withheld-message-failed"
GROUP = "chat-message-processing"
SERVICES = ["connectparticipant"]

#: A message processor that approves every message except one starting "unprocessable", where it raises.
_PROCESSOR = """
def handler(event, context):
    if event["chatContent"]["content"].startswith("unprocessable"):
        raise ValueError("this processor cannot handle the message")
    return {"status": "APPROVED"}
"""


@tags(
    "axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data",
                                                                 "depends:aws-managed-policy:AWSLambdaBasicExecutionRole"
)
def run(ctx) -> None:
    """When the contact's message processor raises under DO_NOT_DELIVER_UNPROCESSED_MESSAGE, GetTranscript
    marks that message FAILED; an approved message carries no status, nor does the same failure under
    DELIVER_UNPROCESSED_MESSAGE.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/redaction-message-processing.html
    """
    connect = ctx.client("connect")
    cp = ctx.client("connectparticipant")
    processor_arn = _connect_function(ctx, _execution_role(ctx), _PROCESSOR)
    instance_id = _new_instance(ctx, connect)
    association = connect.create_integration_association(
        InstanceId=instance_id, IntegrationType="MESSAGE_PROCESSOR", IntegrationArn=processor_arn
    )["IntegrationAssociationId"]
    ctx.on_cleanup(
        _gone_ok(
            lambda: connect.delete_integration_association(
                InstanceId=instance_id, IntegrationAssociationId=association
            ),
            "ResourceNotFoundException",
        )
    )
    flow_id = _greeting_flow(ctx, connect, instance_id)

    tokens = {}
    for mode in ("DELIVER_UNPROCESSED_MESSAGE", "DO_NOT_DELIVER_UNPROCESSED_MESSAGE"):
        chat = connect.start_chat_contact(
            InstanceId=instance_id,
            ContactFlowId=flow_id,
            ParticipantDetails={"DisplayName": "Customer"},
            ChatDurationInMinutes=60,
        )
        connect.start_contact_media_processing(
            InstanceId=instance_id, ContactId=chat["ContactId"], ProcessorArn=processor_arn, FailureMode=mode
        )
        tokens[mode] = cp.create_participant_connection(
            ParticipantToken=chat["ParticipantToken"], Type=["CONNECTION_CREDENTIALS"]
        )["ConnectionCredentials"]["ConnectionToken"]

    sent = {}
    for mode, token in tokens.items():
        for text in (f"routine question {uuid.uuid4()}", f"unprocessable request {uuid.uuid4()}"):
            sent[(mode, text.split()[0])] = cp.send_message(
                ContentType="text/plain", Content=text, ConnectionToken=token
            )["Id"]

    def status_of(items, message_id):
        item = next((i for i in items if i.get("Id") == message_id), None)
        return None if item is None else (item.get("MessageMetadata") or {}).get("MessageProcessingStatus", "")

    def statuses():
        """Status of every sent message, keyed as ``sent``, from one read of each chat's transcript."""
        items = {mode: _transcript(cp, token) for mode, token in tokens.items()}
        return {key: status_of(items[key[0]], message_id) for key, message_id in sent.items()}

    expected = {
        ("DELIVER_UNPROCESSED_MESSAGE", "routine"): "",
        ("DELIVER_UNPROCESSED_MESSAGE", "unprocessable"): "",
        ("DO_NOT_DELIVER_UNPROCESSED_MESSAGE", "routine"): "",
        ("DO_NOT_DELIVER_UNPROCESSED_MESSAGE", "unprocessable"): "FAILED",
    }
    sent_at = time.monotonic()
    _settle(
        statuses,
        lambda got: got[("DO_NOT_DELIVER_UNPROCESSED_MESSAGE", "unprocessable")] == "FAILED"
        and all(status is not None for status in got.values()),
        "FAILED on the withheld message, with every other message in its transcript",
        budget_s=180.0,
    )
    # FAILED shows the processor has run; holding every status over reads spaced by its latency
    # keeps a status that arrives later from passing as none.
    spacing = max(5.0, time.monotonic() - sent_at)
    for read in range(4):
        got = statuses()
        assert got == expected, f"read {read + 1} of 4: expected statuses {expected!r}, got {got!r}"
        if read < 3:
            time.sleep(spacing)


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
        InstanceAlias=ctx.unique_name("sim2real-cpmp-").lower()[:45],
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
        Name=ctx.unique_name("sim2real-cpmp-flow-"),
        Type="CONTACT_FLOW",
        Content=json.dumps(content),
        Tags={"sim2real": CHECK},
    )["ContactFlowId"]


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
