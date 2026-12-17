"""disable-image-refused-for-deregistered-ami-emits-no-disabled-event."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disable-image-refused-for-deregistered-ami-emits-no-disabled-event"
GROUP = "ami-events"
SERVICES = ["ec2", "events"]

_DETAIL_TYPE = "EC2 AMI State Change"
_MARK_SOURCE = "sim2real.ami.readiness"
_MARK_TYPE = "rule readiness mark"
_EC2_ID = "[0-9a-f]{8}(?:[0-9a-f]{9})?"


def _teardown(undo, *not_found: str):
    """Cleanup that re-raises every failure except the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str, str]:
    """``(code, message, request id)`` of the refusal ``fn`` raises; an acceptance raises."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _drop_snapshot(ec2, snap: str) -> None:
    """Delete ``snap``, backing off while a just-deregistered AMI still holds it."""
    for attempt in range(8):
        try:
            ec2.delete_snapshot(SnapshotId=snap)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSnapshot.NotFound":
                return
            if code != "InvalidSnapshot.InUse":
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"snapshot {snap} stayed in use by an AMI through every delete attempt")


def _ami(ctx, ec2, snap: str) -> str:
    """Register one tagged EBS-backed AMI on ``snap`` and register its deregistration."""
    image = ec2.register_image(
        Name=ctx.unique_name("sim2real-xsvc-ami-"), RootDeviceName="/dev/xvda",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {
            "SnapshotId": snap, "VolumeType": "gp3", "DeleteOnTermination": True}}],
        VirtualizationType="hvm", Architecture="x86_64", EnaSupport=True,
        TagSpecifications=[{"ResourceType": "image", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda: ec2.deregister_image(ImageId=image), "InvalidAMIID.NotFound",
                             "InvalidAMIID.Unavailable"))
    assert image.startswith("ami-") and len(image) == 21, f"RegisterImage returned id {image!r}"
    return image


class _Inbox:
    """Every event the rule's queue delivered, kept so later waits and asserts see all of them."""

    def __init__(self, sqs, url: str) -> None:
        self.sqs, self.url, self.events = sqs, url, []

    def pull(self) -> None:
        msgs = self.sqs.receive_message(QueueUrl=self.url, MaxNumberOfMessages=10,
                                        WaitTimeSeconds=2).get("Messages", [])
        for m in msgs:
            self.events.append(json.loads(m["Body"]))
            self.sqs.delete_message(QueueUrl=self.url, ReceiptHandle=m["ReceiptHandle"])

    def within(self, match, budget_s: float):
        """The first delivered event ``match`` accepts, or ``None`` once ``budget_s`` passes."""
        deadline = time.monotonic() + budget_s
        while True:
            hit = next((e for e in self.events if match(e)), None)
            if hit is not None or time.monotonic() > deadline:
                return hit
            self.pull()

    def until(self, match, what: str, budget_s: float = 240.0) -> dict:
        hit = self.within(match, budget_s)
        if hit is None:
            got = [(e["detail"].get("ImageId", "")[-6:], e["detail"].get("State"),
                    e["detail"].get("RequestId", "")[:8]) for e in self.events]
            raise AssertionError(f"{what} never arrived; received {got!r}")
        return hit


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:eventing", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """DisableImage refused for a deregistered AMI puts no AMI State Change event on the default bus,
    while each accepted DisableImage, DeregisterImage and EnableImage puts one carrying its request id.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-ami-events.html
    """
    ec2 = ctx.client("ec2")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    label = [{"Key": "sim2real", "Value": CHECK}]

    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zone, "the region reports no available zone"
    vol = ec2.create_volume(AvailabilityZone=zone[0], Size=1, VolumeType="gp3",
                            TagSpecifications=[{"ResourceType": "volume", "Tags": label}])["VolumeId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_volume(VolumeId=vol), "InvalidVolume.NotFound"))
    assert re.fullmatch(f"vol-{_EC2_ID}", vol), f"CreateVolume returned id {vol!r}"
    ec2.get_waiter("volume_available").wait(VolumeIds=[vol], WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    snap = ec2.create_snapshot(VolumeId=vol, Description="sim2real AMI root",
                               TagSpecifications=[{"ResourceType": "snapshot", "Tags": label}])["SnapshotId"]
    ctx.on_cleanup(lambda: _drop_snapshot(ec2, snap))
    assert re.fullmatch(f"snap-{_EC2_ID}", snap), f"CreateSnapshot returned id {snap!r}"
    ec2.get_waiter("snapshot_completed").wait(SnapshotIds=[snap],
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 240})
    subject = _ami(ctx, ec2, snap)
    witness = _ami(ctx, ec2, snap)
    ec2.get_waiter("image_available").wait(ImageIds=[subject, witness],
                                           WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-ami-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert queue_arn == f"arn:aws:sqs:{ctx.region}:{ctx.account}:{url.rsplit('/', 1)[-1]}", (
        "GetQueueAttributes returned a QueueArn not naming the created queue"
    )
    rule = ctx.unique_name("sim2real-xsvc-ami-rule-")
    rule_arn = events.put_rule(Name=rule, Tags=label, EventPattern=json.dumps({
        "source": ["aws.ec2", _MARK_SOURCE], "detail-type": [_DETAIL_TYPE, _MARK_TYPE],
        "detail": {"ImageId": [subject, witness]},
    }))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:rule/{re.escape(rule)}",
                        rule_arn), "PutRule returned an ARN not naming the rule in this account and region"
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    put = events.put_targets(Rule=rule, Targets=[{"Id": "inbox", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["inbox"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the queue: {put['FailedEntries']!r}"

    inbox = _Inbox(sqs, url)
    for _ in range(10):
        sent = events.put_events(Entries=[{"Source": _MARK_SOURCE, "DetailType": _MARK_TYPE,
                                           "Detail": json.dumps({"ImageId": subject})}])
        assert sent["FailedEntryCount"] == 0, f"PutEvents refused the mark: {sent['Entries']!r}"
        for _ in range(3):
            inbox.pull()
        if any(e["source"] == _MARK_SOURCE for e in inbox.events):
            break
    inbox.until(lambda e: e["source"] == _MARK_SOURCE, "the rule's readiness mark", budget_s=5)

    def state_event(image, state, request_id):
        return inbox.until(
            lambda e: e["source"] == "aws.ec2" and e["detail"].get("ImageId") == image
            and e["detail"].get("State") == state and e["detail"].get("RequestId") == request_id,
            f"{state!r} of ..{image[-6:]} req {request_id[:8]}",
        )

    # A custom mark can match before the rule sees EC2's own events: warm it on the witness.
    warmed = None
    for _ in range(5):
        warm = ec2.disable_image(ImageId=witness)["ResponseMetadata"]["RequestId"]
        warmed = inbox.within(
            lambda e, rid=warm: e["source"] == "aws.ec2" and e["detail"].get("RequestId") == rid, 60)
        if warmed is not None:
            break
        ec2.enable_image(ImageId=witness)
    assert warmed is not None, f"no EC2 AMI event reached the rule; received {inbox.events!r}"

    accepted = []
    for call, state in ((ec2.disable_image, "disabled"), (ec2.deregister_image, "deregistered")):
        answer = call(ImageId=subject)
        assert answer["Return"] is True, f"{call.__name__} returned {answer['Return']!r}"
        rid = answer["ResponseMetadata"]["RequestId"]
        env = state_event(subject, state, rid)
        assert env["detail-type"] == _DETAIL_TYPE and env["detail"]["ErrorMessage"] == "", (
            f"the {state!r} event reads {env!r}"
        )
        assert env["resources"] == [f"arn:aws:ec2:{ctx.region}::image/{subject}"], (
            f"the {state!r} event names resources {env['resources']!r}"
        )
        accepted.append(rid)

    code, message, refused_rid = _refusal(lambda: ec2.disable_image(ImageId=subject))
    assert (code, message) == ("InvalidAMIID.NotFound", f"Invalid ImageId: {subject}"), (
        f"DisableImage on the deregistered AMI was refused as {(code, message)!r}"
    )
    control = ec2.enable_image(ImageId=witness)
    assert control["Return"] is True, f"EnableImage on the live AMI returned {control['Return']!r}"
    barrier_start = time.monotonic()
    state_event(witness, "available", control["ResponseMetadata"]["RequestId"])
    latency = time.monotonic() - barrier_start
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        inbox.pull()

    mine = [e for e in inbox.events if e["source"] == "aws.ec2" and e["detail"]["ImageId"] == subject]
    late = [e["detail"] for e in mine if e["detail"].get("RequestId") == refused_rid
            or e["detail"].get("State") not in ("available", "disabled", "deregistered")]
    assert late == [], f"the refused DisableImage still produced events {late!r}"
    disabled = {e["detail"]["RequestId"] for e in mine if e["detail"]["State"] == "disabled"}
    assert disabled == {accepted[0]}, (
        f"disabled events of the subject carry request ids {sorted(disabled)!r}, "
        f"expected only the accepted DisableImage's"
    )
    deadline = time.monotonic() + 120
    while True:
        gone = ec2.describe_images(Filters=[{"Name": "image-id", "Values": [subject]}],
                                   Owners=["self"], IncludeDisabled=True)["Images"]
        if not gone or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert gone == [], f"the deregistered AMI still describes as {[i['State'] for i in gone]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
