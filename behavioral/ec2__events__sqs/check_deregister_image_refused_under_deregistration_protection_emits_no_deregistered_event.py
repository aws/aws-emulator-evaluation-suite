"""deregister-image-refused-under-deregistration-protection-emits-no-deregistered-event."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deregister-image-refused-under-deregistration-protection-emits-no-deregistered-event"
GROUP = "eventing"
SERVICES = ["ec2", "events", "sqs"]

_DETAIL_TYPE = "EC2 AMI State Change"
_DEVICE = "/dev/xvda"
_PROBE_SOURCE = "sim2real.ami-rule-probe"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 60.0))


def _queue_for_rule(ctx, events, sqs, name: str, image_ids: list[str]) -> str:
    """A queue receiving every AMI state change of ``image_ids`` from the default bus."""
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    pattern = {"source": ["aws.ec2", _PROBE_SOURCE], "detail-type": [_DETAIL_TYPE],
               "detail": {"ImageId": image_ids}}
    rule_arn = events.put_rule(Name=name, EventPattern=json.dumps(pattern), State="ENABLED",
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=name), "ResourceNotFoundException"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    put = events.put_targets(Rule=name, Targets=[{"Id": "q", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the queue: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=name, Ids=["q"]),
                             "ResourceNotFoundException"))
    return url


def _rule_live(ctx, events, sqs, url: str, image: str) -> None:
    """Return once the new rule delivers a matching custom event, so no EC2 event is missed."""
    nonce = ctx.unique_name("probe-")
    deadline = time.monotonic() + _budget_s(ctx, 240.0)
    for _ in range(24):
        sent = events.put_events(Entries=[{
            "Source": _PROBE_SOURCE, "DetailType": _DETAIL_TYPE,
            "Detail": json.dumps({"ImageId": image, "State": nonce})}])
        assert sent["FailedEntryCount"] == 0, f"PutEvents refused the probe: {sent['Entries']!r}"
        got = _drain(sqs, url)
        if any(e["detail"].get("State") == nonce for e in got):
            return
        if time.monotonic() > deadline:
            break
    raise AssertionError("the rule never delivered a matching custom event to its queue")


def _drain(sqs, url: str) -> list[dict]:
    """Receive and delete up to ten events the queue holds."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    out = []
    for msg in got.get("Messages", []):
        out.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


def _await_event(ctx, sqs, url: str, seen: list[dict], match, what: str) -> dict:
    """The first collected event ``match`` accepts, draining into ``seen`` until it arrives."""
    deadline = time.monotonic() + _budget_s(ctx, 300.0)
    while True:
        hits = [e for e in seen if match(e)]
        if hits:
            return hits[0]
        if time.monotonic() > deadline:
            states = [(e.get("detail", {}).get("State")) for e in seen]
            raise AssertionError(f"no {what} event arrived; states received: {states!r}")
        seen.extend(_drain(sqs, url))


def _delete_snapshot(ec2, snap: str) -> None:
    """Delete ``snap``, waiting out the moment a just-deregistered AMI still holds it."""
    for attempt in range(8):
        try:
            ec2.delete_snapshot(SnapshotId=snap)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSnapshot.InUse" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))


def _image(ctx, ec2, name: str) -> str:
    """A 1 GiB EBS-backed AMI registered from a snapshot of an empty volume."""
    tag = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]
    zone = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"][0]["ZoneName"]
    vol = ec2.create_volume(AvailabilityZone=zone, Size=1, VolumeType="gp3",
                            TagSpecifications=[{"ResourceType": "volume", "Tags": tag}])["VolumeId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_volume(VolumeId=vol), "InvalidVolume.NotFound"))
    ec2.get_waiter("volume_available").wait(
        VolumeIds=[vol], WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    snap = ec2.create_snapshot(
        VolumeId=vol, TagSpecifications=[{"ResourceType": "snapshot", "Tags": tag}])["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda: _delete_snapshot(ec2, snap), "InvalidSnapshot.NotFound"))
    ec2.get_waiter("snapshot_completed").wait(
        SnapshotIds=[snap], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    image = ec2.register_image(
        Name=name, Architecture="x86_64", RootDeviceName=_DEVICE, VirtualizationType="hvm",
        EnaSupport=True,
        BlockDeviceMappings=[{"DeviceName": _DEVICE,
                              "Ebs": {"SnapshotId": snap, "DeleteOnTermination": True}}],
        TagSpecifications=[{"ResourceType": "image", "Tags": tag}])["ImageId"]
    ctx.on_cleanup(_teardown(lambda: ec2.deregister_image(ImageId=image),
                             "InvalidAMIID.Unavailable", "InvalidAMIID.NotFound"))
    return image


def _refusal(fn) -> tuple[str, str, str]:
    """``(code, message, request id)`` of the refusal ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _collect_for(ctx, sqs, url: str, seen: list[dict], window_s: float) -> None:
    """Drain ``url`` into ``seen`` for ``window_s`` seconds."""
    deadline = time.monotonic() + min(window_s, _budget_s(ctx, window_s))
    while time.monotonic() < deadline:
        seen.extend(_drain(sqs, url))


@tags("axis:rejection", "cap:c4", "concern:eventing", "concern:negative-classes",
      "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeregisterImage refused by deregistration protection puts no deregistered AMI State Change
    on the bus; once protection is off the same call succeeds and only its own event arrives.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-ami-events.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ami-deregistration-protection.html
    """
    ec2, events, sqs = ctx.client("ec2"), ctx.client("events"), ctx.client("sqs")
    name = ctx.unique_name("sim2real-xsvc-amiprot-")
    image = _image(ctx, ec2, name)
    url = _queue_for_rule(ctx, events, sqs, name, [image])
    _rule_live(ctx, events, sqs, url, image)
    ec2.get_waiter("image_available").wait(
        ImageIds=[image], WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    on = ec2.enable_image_deregistration_protection(ImageId=image)
    ctx.on_cleanup(_teardown(lambda: ec2.disable_image_deregistration_protection(ImageId=image),
                             "InvalidAMIID.Unavailable", "InvalidAMIID.NotFound"))
    assert on["Return"] == "enabled-without-cooldown", (
        f"EnableImageDeregistrationProtection returned {on['Return']!r}")

    code, message, refused_req = _refusal(lambda: ec2.deregister_image(ImageId=image))
    assert (code, message) == ("OperationNotPermitted", (
        f"{image} can't be deregistered because deregistration protection is "
        "enabled-without-cooldown. Please disable protection and try again.")), (
        f"a protected DeregisterImage was refused with {(code, message)!r}")
    kept = ec2.describe_images(ImageIds=[image])["Images"]
    assert [(i["State"], i["DeregistrationProtection"]) for i in kept] == [
        ("available", "enabled-without-cooldown")], (
        f"after the refusal the AMI reads {[(i['State'], i.get('DeregistrationProtection')) for i in kept]!r}")

    off = ec2.disable_image_deregistration_protection(ImageId=image)
    assert off["Return"] == "disabled", (
        f"DisableImageDeregistrationProtection returned {off['Return']!r}")
    started = time.monotonic()
    gone = ec2.deregister_image(ImageId=image)
    assert gone["Return"] is True, f"the unprotected DeregisterImage returned {gone['Return']!r}"
    ok_req = gone["ResponseMetadata"]["RequestId"]
    seen: list[dict] = []
    env = _await_event(ctx, sqs, url, seen,
                       lambda e: e["detail"].get("RequestId") == ok_req, "DeregisterImage")
    latency = time.monotonic() - started
    assert env["detail"] == {"RequestId": ok_req, "ImageId": image, "State": "deregistered",
                             "ErrorMessage": ""}, f"deregistered event detail was {env['detail']!r}"
    assert env["resources"] == [f"arn:aws:ec2:{ctx.region}::image/{image}"], (
        f"deregistered event resources were {env['resources']!r}")

    # The refused call came first, so its event, had there been one, is already due.
    _collect_for(ctx, sqs, url, seen, max(10.0, 3 * latency))
    stray = [(e["detail"].get("State"), e["detail"].get("RequestId") == refused_req)
             for e in seen if e["source"] == "aws.ec2"
             and e["detail"].get("RequestId") != ok_req and e["detail"].get("State") != "available"]
    assert stray == [], f"events other than the successful deregistration arrived: {stray!r}"
    left = ec2.describe_images(Owners=["self"], Filters=[{"Name": "name", "Values": [name]}],
                               IncludeDisabled=True)["Images"]
    assert left == [], f"the deregistered AMI is still listed as {[i['State'] for i in left]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
