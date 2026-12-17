"""volume-resize-emits-modify-volume-notification-carrying-its-request-id."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "volume-resize-emits-modify-volume-notification-carrying-its-request-id"
GROUP = "event-propagation"
SERVICES = ["ec2", "events", "sqs"]

_PROBE_SOURCE = "custom.ebs-rule-probe"
_PATTERN = {
    "source": ["aws.ec2", _PROBE_SOURCE],
    "detail-type": ["EBS Volume Notification"],
    "detail": {"event": ["modifyVolume"]},
}
_RESULTS = {"optimizing", "completed"}
_START_GIB = 1
_GROWN_GIB = 2
_REQUEST_ID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120.0))


def _wait_for(read, done, *, limit_s: float, label: str):
    """Read until ``done(value)`` holds; raise with the last value once ``limit_s`` passes."""
    stop = time.monotonic() + limit_s
    seen = None
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached in {limit_s:.0f}s, last read {seen!r}")
        time.sleep(2.0)


def _ignore_missing(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _queue_for_rule(ctx, sqs, events, base: str) -> str:
    """A queue fed by a default-bus rule matching modifyVolume notifications."""
    url = sqs.create_queue(QueueName=base, tags={"sim2real": "1"})["QueueUrl"]
    ctx.on_cleanup(
        _ignore_missing(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(base)}", url), (
        "CreateQueue QueueUrl does not end in the account and queue name"
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(base)}", queue_arn), (
        "QueueArn does not name the Region, account and queue"
    )
    rule_arn = events.put_rule(
        Name=base,
        EventPattern=json.dumps(_PATTERN),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": "1"}],
    )["RuleArn"]
    ctx.on_cleanup(
        _ignore_missing(lambda: events.delete_rule(Name=base), "ResourceNotFoundException")
    )
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
    }
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={"Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})},
    )
    events.put_targets(Rule=base, Targets=[{"Id": "inbox", "Arn": queue_arn}])
    ctx.on_cleanup(
        _ignore_missing(
            lambda: events.remove_targets(Rule=base, Ids=["inbox"]), "ResourceNotFoundException"
        )
    )
    return url


def _pull(sqs, url: str) -> list:
    out = []
    for msg in sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5
    ).get("Messages", []):
        out.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


def _await_rule_live(events, sqs, url: str, base: str) -> None:
    """Send look-alike events from a custom source until one reaches the queue through the rule."""
    for _ in range(20):
        events.put_events(Entries=[{
            "Source": _PROBE_SOURCE,
            "DetailType": "EBS Volume Notification",
            "Detail": json.dumps({"event": "modifyVolume", "probe": base}),
        }])
        if any(e.get("source") == _PROBE_SOURCE for e in _pull(sqs, url)):
            return
    raise AssertionError("the modifyVolume rule delivered none of 20 probe events to its queue")


def _zone(ec2) -> str:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, f"no available zone in the Region: {zones!r}"
    return zones[0]


def _drop_volume(ec2, vol: str) -> None:
    ec2.delete_volume(VolumeId=vol)
    ec2.get_waiter("volume_deleted").wait(VolumeIds=[vol], WaiterConfig={"Delay": 2, "MaxAttempts": 60})


@tags("axis:happy-path", "cap:c4", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Growing a volume emits modifyVolume EBS Volume Notifications that name the volume ARN
    and carry the ModifyVolume request id; the modification completes at the grown size.
    """
    ec2 = ctx.client("ec2")
    sqs = ctx.client("sqs")
    events = ctx.client("events")
    base = ctx.unique_name("sim2real-ebsmod-")

    url = _queue_for_rule(ctx, sqs, events, base)
    _await_rule_live(events, sqs, url, base)

    vol = ec2.create_volume(
        AvailabilityZone=_zone(ec2),
        Size=_START_GIB,
        VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": "1"}, {"Key": "Name", "Value": base}]}],
    )["VolumeId"]
    ctx.on_cleanup(_ignore_missing(lambda v=vol: _drop_volume(ec2, v), "InvalidVolume.NotFound"))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", vol), f"CreateVolume VolumeId of length {len(vol)} is not vol-<hex>"
    _wait_for(
        lambda: ec2.describe_volumes(VolumeIds=[vol])["Volumes"][0]["State"],
        lambda s: s == "available",
        limit_s=_budget(ctx, 300.0),
        label=f"volume {vol} available",
    )

    resp = ec2.modify_volume(VolumeId=vol, Size=_GROWN_GIB)
    request_id = resp["ResponseMetadata"]["RequestId"]
    assert isinstance(request_id, str) and re.fullmatch(_REQUEST_ID, request_id), (
        "the ModifyVolume request id is not in UUID form"
    )
    assert resp["VolumeModification"]["TargetSize"] == _GROWN_GIB, (
        f"ModifyVolume target size {resp['VolumeModification'].get('TargetSize')!r}, "
        f"expected {_GROWN_GIB}"
    )

    volume_arn = f"arn:aws:ec2:{ctx.region}:{ctx.account}:volume/{vol}"
    received: list = []

    def mine() -> list:
        received.extend(_pull(sqs, url))
        return [e for e in received if volume_arn in e.get("resources", [])]

    found = _wait_for(mine, bool, limit_s=_budget(ctx, 900.0), label=f"modifyVolume event for {vol}")

    for env in found:
        assert env.get("source") == "aws.ec2", f"event source was {env.get('source')!r}"
        assert env.get("detail-type") == "EBS Volume Notification", (
            f"detail-type was {env.get('detail-type')!r}"
        )
        assert env.get("account") == ctx.account, "event account is not the volume owner's account"
        assert env.get("region") == ctx.region, f"event region {env.get('region')!r} != {ctx.region!r}"
        assert env.get("resources") == [volume_arn], (
            f"resources should be exactly the volume ARN, got {len(env.get('resources', []))} entries"
        )
        detail = env.get("detail", {})
        assert detail.get("event") == "modifyVolume", f"detail.event was {detail.get('event')!r}"
        # A modification reports its optimizing and completed states; either may arrive first.
        assert detail.get("result") in _RESULTS, f"detail.result was {detail.get('result')!r}"
        assert detail.get("cause") == "", f"detail.cause was {detail.get('cause')!r}"
        assert detail.get("request-id") == request_id, (
            "detail.request-id does not match the ModifyVolume request id "
            f"(got a value of length {len(str(detail.get('request-id')))})"
        )

    _wait_for(
        lambda: ec2.describe_volumes_modifications(VolumeIds=[vol])["VolumesModifications"][0][
            "ModificationState"
        ],
        lambda s: s == "completed",
        limit_s=_budget(ctx, 900.0),
        label=f"modification of {vol} completed",
    )
    size = ec2.describe_volumes(VolumeIds=[vol])["Volumes"][0]["Size"]
    assert size == _GROWN_GIB, f"DescribeVolumes size {size!r}, expected {_GROWN_GIB}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
