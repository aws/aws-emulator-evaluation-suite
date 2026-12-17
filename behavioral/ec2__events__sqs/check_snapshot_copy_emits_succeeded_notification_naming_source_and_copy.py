"""snapshot-copy-emits-succeeded-notification-naming-source-and-copy."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapshot-copy-emits-succeeded-notification-naming-source-and-copy"
GROUP = "event-propagation"
SERVICES = ["ec2", "events", "sqs"]


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 150.0))


def _await(look, accept, *, within: float, about: str):
    """Repeat ``look`` until ``accept`` holds, raising with the last answer after ``within`` s."""
    deadline = time.monotonic() + within
    answer = None
    while True:
        answer = look()
        if accept(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{about}: still waiting after {within:.0f}s, last {answer!r}")
        time.sleep(2.0)


def _tolerate(undo, *missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _labels(name: str) -> list:
    return [{"Key": "sim2real", "Value": "1"}, {"Key": "Name", "Value": name}]


def _snapshot_state(ec2, snap: str) -> str:
    return ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0]["State"]


def _drop_volume(ec2, vol: str) -> None:
    ec2.delete_volume(VolumeId=vol)
    ec2.get_waiter("volume_deleted").wait(VolumeIds=[vol], WaiterConfig={"Delay": 2, "MaxAttempts": 60})


@tags("axis:happy-path", "cap:c4", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A completed same-Region CopySnapshot emits a copySnapshot/succeeded EBS Snapshot Notification
    whose snapshot_id names the copy and whose source names the original, as a standard transfer.
    """
    ec2 = ctx.client("ec2")
    sqs = ctx.client("sqs")
    events = ctx.client("events")
    label = ctx.unique_name("sim2real-snapcopy-")

    url = sqs.create_queue(QueueName=label, tags={"sim2real": "1"})["QueueUrl"]
    ctx.on_cleanup(
        _tolerate(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(label)}", url), (
        "CreateQueue QueueUrl does not end in the account and queue name"
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    owned = re.fullmatch(rf"arn:([^:]+):sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(label)}", queue_arn)
    assert owned, "QueueArn does not name the Region, account and queue"
    partition = owned.group(1)
    rule_arn = events.put_rule(
        Name=label,
        EventPattern=json.dumps({
            "source": ["aws.ec2"],
            "detail-type": ["EBS Snapshot Notification"],
            "detail": {"event": ["copySnapshot"]},
        }),
        Tags=[{"Key": "sim2real", "Value": "1"}],
    )["RuleArn"]
    ctx.on_cleanup(_tolerate(lambda: events.delete_rule(Name=label), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    events.put_targets(Rule=label, Targets=[{"Id": "copies", "Arn": queue_arn}])
    ctx.on_cleanup(
        _tolerate(lambda: events.remove_targets(Rule=label, Ids=["copies"]), "ResourceNotFoundException")
    )

    zone = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )[0]
    vol = ec2.create_volume(
        AvailabilityZone=zone, Size=1, VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": _labels(label)}],
    )["VolumeId"]
    ctx.on_cleanup(_tolerate(lambda v=vol: _drop_volume(ec2, v), "InvalidVolume.NotFound"))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", vol), f"CreateVolume VolumeId of length {len(vol)} is not vol-<hex>"
    _await(
        lambda: ec2.describe_volumes(VolumeIds=[vol])["Volumes"][0]["State"],
        lambda s: s == "available", within=_cap(ctx, 300.0), about=f"volume {vol} available",
    )

    original = ec2.create_snapshot(
        VolumeId=vol, Description="sim2real copy source",
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": _labels(label)}],
    )["SnapshotId"]
    ctx.on_cleanup(
        _tolerate(lambda s=original: ec2.delete_snapshot(SnapshotId=s), "InvalidSnapshot.NotFound")
    )
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", original), (
        f"CreateSnapshot SnapshotId of length {len(original)} is not snap-<hex>"
    )
    _await(
        lambda: _snapshot_state(ec2, original), lambda s: s == "completed",
        within=_cap(ctx, 900.0), about=f"snapshot {original} completed",
    )

    copy = ec2.copy_snapshot(
        SourceRegion=ctx.region, SourceSnapshotId=original, Description="sim2real copy",
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": _labels(label)}],
    )["SnapshotId"]
    ctx.on_cleanup(
        _tolerate(lambda s=copy: ec2.delete_snapshot(SnapshotId=s), "InvalidSnapshot.NotFound")
    )
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", copy), (
        f"CopySnapshot SnapshotId of length {len(copy)} is not snap-<hex>"
    )
    assert copy != original, "CopySnapshot returned the source snapshot's id"
    _await(
        lambda: _snapshot_state(ec2, copy), lambda s: s == "completed",
        within=_cap(ctx, 900.0), about=f"copy {copy} completed",
    )

    # The EBS snapshot notification writes the Region where an ARN holds the account.
    copy_arn = f"arn:{partition}:ec2::{ctx.region}:snapshot/{copy}"
    source_arn = f"arn:{partition}:ec2::{ctx.region}:snapshot/{original}"
    inbox: list = []

    def copies() -> list:
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get(
            "Messages", []
        ):
            inbox.append(json.loads(m["Body"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        return [e for e in inbox if e.get("detail", {}).get("snapshot_id") == copy_arn]

    hits = _await(copies, bool, within=_cap(ctx, 600.0), about=f"copySnapshot event for {copy}")

    for env in hits:
        assert env.get("source") == "aws.ec2", f"event source {env.get('source')!r}"
        assert env.get("detail-type") == "EBS Snapshot Notification", (
            f"detail-type {env.get('detail-type')!r}"
        )
        assert env.get("account") == ctx.account, "event account is not the snapshot owner's account"
        assert env.get("region") == ctx.region, f"event region {env.get('region')!r}"
        assert env.get("resources") == [copy_arn], (
            f"resources should name only the copy; {len(env.get('resources', []))} entries"
        )
        detail = env["detail"]
        assert detail.get("event") == "copySnapshot", f"detail.event {detail.get('event')!r}"
        assert detail.get("result") == "succeeded", f"detail.result {detail.get('result')!r}"
        assert detail.get("cause") == "", f"detail.cause {detail.get('cause')!r}"
        assert detail.get("source") == source_arn, (
            "detail.source should name the source snapshot "
            f"(matches original: {detail.get('source') == source_arn}, "
            f"matches copy: {detail.get('source') == copy_arn})"
        )
        assert detail.get("transferType") == "standard", (
            f"detail.transferType {detail.get('transferType')!r}"
        )

    copied = ec2.describe_snapshots(SnapshotIds=[copy])["Snapshots"][0]
    assert copied["VolumeSize"] == 1, f"the copy reports VolumeSize {copied['VolumeSize']!r}, expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
