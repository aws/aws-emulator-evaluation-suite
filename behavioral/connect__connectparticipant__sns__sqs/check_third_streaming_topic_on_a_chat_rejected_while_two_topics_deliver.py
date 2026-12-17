"""third-streaming-topic-on-a-chat-rejected-while-two-topics-deliver."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "third-streaming-topic-on-a-chat-rejected-while-two-topics-deliver"
GROUP = "chat"
SERVICES = ["connect", "connectparticipant", "sns", "sqs"]

_DENIED = "User is not authorized to access this resource with an explicit deny in an identity-based policy"
_OVER = "The API has throttled due to throttling limit exceeded"


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success is a failure of the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_instance(connect, instance_id):
    """Delete the instance and wait until a describe no longer finds it."""
    connect.delete_instance(InstanceId=instance_id)
    deadline = time.monotonic() + 50.0
    pause = 1.0
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"instance {instance_id} still described 50 s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _new_instance(ctx, connect):
    """An ACTIVE instance of the check's own, with its delete registered at once."""
    alias = ctx.unique_name("sim2real-xsvc-st").lower()[:45]
    made = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED", InstanceAlias=alias,
        InboundCallsEnabled=False, OutboundCallsEnabled=False, Tags={"sim2real": CHECK},
    )
    instance_id = made["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop_instance(connect, instance_id), "ResourceNotFoundException"))
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(420.0, left - 120.0))
    pause = 2.0
    while True:
        status = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if status != "CREATION_IN_PROGRESS":
            break
        if time.monotonic() > deadline:
            raise AssertionError("instance still CREATION_IN_PROGRESS at the deadline")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    assert status == "ACTIVE", f"new instance settled in {status!r}, expected 'ACTIVE'"
    return instance_id


def _holding_flow(connect, instance_id):
    """A flow that parks the chat in the instance's BasicQueue, so the chat stays open."""
    queues = [
        q for page in connect.get_paginator("list_queues").paginate(
            InstanceId=instance_id, QueueTypes=["STANDARD"])
        for q in page["QueueSummaryList"]
    ]
    basic = [q["Arn"] for q in queues if q.get("Name") == "BasicQueue"]
    assert len(basic) == 1, f"a new instance should hold one BasicQueue; queues were {[q.get('Name') for q in queues]!r}"
    content = {
        "Version": "2019-10-30",
        "StartAction": "park",
        "Actions": [
            {"Identifier": "park", "Type": "UpdateContactTargetQueue",
             "Parameters": {"QueueId": basic[0]},
             "Transitions": {"NextAction": "enqueue",
                             "Errors": [{"NextAction": "end", "ErrorType": "NoMatchingError"}]}},
            {"Identifier": "enqueue", "Type": "TransferContactToQueue", "Parameters": {},
             "Transitions": {"NextAction": "end",
                             "Errors": [{"NextAction": "end", "ErrorType": "QueueAtCapacity"},
                                        {"NextAction": "end", "ErrorType": "NoMatchingError"}]}},
            {"Identifier": "end", "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}},
        ],
    }
    made = connect.create_contact_flow(
        InstanceId=instance_id, Name="hold-in-basic-queue", Type="CONTACT_FLOW",
        Content=json.dumps(content),
    )
    return made["ContactFlowId"]


def _drain(sqs, queue_url, seen):
    """Move every delivery on the queue into ``seen`` as (topic, contact, type, content)."""
    for m in sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                 MessageAttributeNames=["All"]).get("Messages", []):
        note = json.loads(m["Body"])
        event = json.loads(note["Message"])
        seen.add((note["TopicArn"], event.get("ContactId") or event.get("InitialContactId"),
                  event.get("Type"), event.get("Content")))
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])


def _await(sqs, queue_url, seen, want, budget_s=90.0):
    """Drain until every delivery in ``want`` has been seen; raise naming what did arrive."""
    deadline = time.monotonic() + budget_s
    while not want <= seen:
        if time.monotonic() > deadline:
            raise AssertionError(f"deliveries {sorted(want - seen)!r} never arrived; saw {sorted(seen)!r}")
        _drain(sqs, queue_url, seen)
    return time.monotonic()


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A chat streams to at most two SNS topics: one from StartChatContact and one from
    StartContactStreaming deliver the customer's message, a third is refused with
    LimitExceededException until one stream stops; streaming alone returns no connection details.
    """
    connect = ctx.client("connect")
    once = ctx.client("connect", config=Config(retries={"total_max_attempts": 1}))
    part = ctx.client("connectparticipant")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    base = ctx.unique_name("sim2real-xsvc-stream")
    queue_url = sqs.create_queue(QueueName=base, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    topics = []
    for label in ("first", "second", "third"):
        arn = sns.create_topic(Name=f"{base}-{label}", Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
        ctx.on_cleanup(_teardown(lambda arn=arn: sns.delete_topic(TopicArn=arn), "NotFound"))
        topics.append(arn)
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topics}}}],
    })})
    for arn in topics:
        sub = sns.subscribe(TopicArn=arn, Protocol="sqs", Endpoint=queue_arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
        ctx.on_cleanup(_teardown(lambda sub=sub: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    instance_id = _new_instance(ctx, connect)
    instance_arn = connect.describe_instance(InstanceId=instance_id)["Instance"]["Arn"]
    for arn in topics:
        sns.set_topic_attributes(TopicArn=arn, AttributeName="Policy", AttributeValue=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "connect.amazonaws.com"},
                           "Action": "sns:Publish", "Resource": arn,
                           "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                                         "ArnEquals": {"aws:SourceArn": instance_arn}}}],
        }))
    flow_id = _holding_flow(connect, instance_id)

    started = connect.start_chat_contact(
        InstanceId=instance_id, ContactFlowId=flow_id, ParticipantDetails={"DisplayName": "Caller"},
        ChatStreamingConfiguration={"StreamingEndpointArn": topics[0]},
    )
    contact_id = started["ContactId"]
    ctx.on_cleanup(_teardown(lambda: connect.stop_contact(InstanceId=instance_id, ContactId=contact_id),
                             "ResourceNotFoundException", "ContactNotFoundException"))
    assert isinstance(contact_id, str) and 1 <= len(contact_id) <= 256, (
        f"ContactId should be a 1-256 character string, got {contact_id!r}"
    )
    participant_token = started.get("ParticipantToken")
    assert isinstance(participant_token, str) and 1 <= len(participant_token) <= 1000, (
        f"ParticipantToken should be a 1-1000 character string, got a {type(participant_token).__name__}"
    )
    first_stream = started.get("StreamingId")
    assert isinstance(first_stream, str) and 1 <= len(first_stream) <= 100, (
        f"a chat started with ChatStreamingConfiguration should return a StreamingId, got {first_stream!r}"
    )
    extra = sorted(k for k in ("ConnectionCredentials", "Websocket") if k in started)
    assert extra == [], f"streaming alone returned connection members {extra!r}"
    code_msg = _refusal(lambda: part.send_message(
        ConnectionToken=participant_token, ContentType="text/plain", Content="unconnected"))
    assert code_msg == ("AccessDeniedException", _DENIED), (
        f"a streaming chat's participant token was used as a connection token and gave {code_msg!r}"
    )

    second_stream = connect.start_contact_streaming(
        InstanceId=instance_id, ContactId=contact_id,
        ChatStreamingConfiguration={"StreamingEndpointArn": topics[1]}, ClientToken=ctx.unique_name("s2"),
    )["StreamingId"]
    assert isinstance(second_stream, str) and second_stream != first_stream, (
        f"the second stream's id {second_stream!r} should differ from the first"
    )
    refused = _refusal(lambda: once.start_contact_streaming(
        InstanceId=instance_id, ContactId=contact_id,
        ChatStreamingConfiguration={"StreamingEndpointArn": topics[2]}, ClientToken=ctx.unique_name("s3"),
    ))
    assert refused == ("LimitExceededException", _OVER), f"a third topic on one chat gave {refused!r}"

    token = part.create_participant_connection(
        ParticipantToken=participant_token, Type=["CONNECTION_CREDENTIALS"], ConnectParticipant=True,
    )["ConnectionCredentials"]["ConnectionToken"]
    assert isinstance(token, str) and 1 <= len(token) <= 1000, (
        f"ConnectionToken should be a 1-1000 character string, got a {type(token).__name__}"
    )
    seen = set()
    hello = ctx.unique_name("two-streams")
    part.send_message(ConnectionToken=token, ContentType="text/plain", Content=hello)
    t0 = time.monotonic()
    want = {(topics[0], contact_id, "MESSAGE", hello), (topics[1], contact_id, "MESSAGE", hello)}
    latency = _await(sqs, queue_url, seen, want) - t0
    hold = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold:
        _drain(sqs, queue_url, seen)
    stray = sorted(s for s in seen if s[0] == topics[2])
    assert stray == [], f"the refused third topic delivered {stray!r}"

    connect.stop_contact_streaming(InstanceId=instance_id, ContactId=contact_id, StreamingId=second_stream)
    third_stream = connect.start_contact_streaming(
        InstanceId=instance_id, ContactId=contact_id,
        ChatStreamingConfiguration={"StreamingEndpointArn": topics[2]}, ClientToken=ctx.unique_name("s4"),
    )["StreamingId"]
    assert isinstance(third_stream, str) and third_stream not in (first_stream, second_stream), (
        f"the restored third stream's id was {third_stream!r}"
    )
    again = ctx.unique_name("after-swap")
    part.send_message(ConnectionToken=token, ContentType="text/plain", Content=again)
    _await(sqs, queue_url, seen,
           {(topics[0], contact_id, "MESSAGE", again), (topics[2], contact_id, "MESSAGE", again)})

    both = connect.start_chat_contact(
        InstanceId=instance_id, ContactFlowId=flow_id, ParticipantDetails={"DisplayName": "Caller"},
        ChatStreamingConfiguration={"StreamingEndpointArn": topics[0]}, ConnectionTypes=["CONNECTION_CREDENTIALS"],
    )
    ctx.on_cleanup(_teardown(
        lambda cid=both["ContactId"]: connect.stop_contact(InstanceId=instance_id, ContactId=cid),
        "ResourceNotFoundException", "ContactNotFoundException"))
    assert isinstance(both["ContactId"], str) and 1 <= len(both["ContactId"]) <= 256, (
        f"ContactId should be a 1-256 character string, got {both['ContactId']!r}"
    )
    assert both["ContactId"] != contact_id, "a second chat returned the first chat's ContactId"
    members = sorted(k for k in ("ConnectionCredentials", "StreamingId", "Websocket") if k in both)
    assert members == ["ConnectionCredentials", "StreamingId"], (
        f"a chat setting both streaming and CONNECTION_CREDENTIALS returned {members!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
