"""update-association-status-message-length-bounds-rejected."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-association-status-message-length-bounds-rejected"
GROUP = "validation"
SERVICES = ["ssm"]

_INSTANCE_TYPE = "t3.nano"
_AL2023_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap_s: float) -> float:
    """A wait's bound: ``cap_s``, cut to the runner's remaining time less a margin, floor 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the status update was expected to be refused, but returned {answer!r}")


def _terminate(ec2, instance_id: str, ctx) -> None:
    """Terminate the instance and wait until EC2 reports it terminated."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    deadline = time.monotonic() + _wait_s(ctx, 300.0)
    while True:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        states = [i["State"]["Name"] for r in found for i in r["Instances"]]
        if not states or states == ["terminated"]:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {states!r} after the termination wait")
        time.sleep(2.0)


def _launch(ctx, ec2, ssm) -> str:
    """One instance of the smallest type, with no instance profile, in a zone that offers it; waits for running."""
    net = ctx.network()
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network {net.availability_zones!r} offers {_INSTANCE_TYPE}"
    image = ssm.get_parameter(Name=_AL2023_AMI)["Parameter"]["Value"]
    label = ctx.unique_name("sim2real-assocmsg-host-")
    launched = ec2.run_instances(
        ImageId=image,
        InstanceType=_INSTANCE_TYPE,
        MinCount=1,
        MaxCount=1,
        SubnetId=net.subnets[zones[0]],
        TagSpecifications=[
            {
                "ResourceType": "instance",
                "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}],
            }
        ],
    )
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(
        _teardown(lambda: _terminate(ec2, instance_id, ctx), "InvalidInstanceID.NotFound")
    )
    deadline = time.monotonic() + _wait_s(ctx, 300.0)
    while True:
        try:
            found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        except ClientError as exc:
            # A just-launched instance id can read as not found for a few seconds.
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            found = []
        states = [i["State"]["Name"] for r in found for i in r["Instances"]]
        if states == ["running"]:
            return instance_id
        assert time.monotonic() < deadline, f"instance never reached running: {states!r}"
        time.sleep(2.0)


def _status(ssm, doc: str, instance_id: str, ctx) -> dict:
    """The association's Status, read once the (document, instance) pair resolves."""
    deadline = time.monotonic() + _wait_s(ctx, 90.0)
    while True:
        try:
            described = ssm.describe_association(Name=doc, InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AssociationDoesNotExist":
                raise
            assert time.monotonic() < deadline, "the new association never became readable"
            time.sleep(2.0)
            continue
        return described["AssociationDescription"].get("Status", {})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An association status Message of 1024 characters is stored and 1025 or 0 are refused,
    leaving the stored status as it was.
    """
    ssm = ctx.client("ssm")
    unchecked = ctx.client("ssm", config=Config(parameter_validation=False))
    ec2 = ctx.client("ec2")

    doc = ctx.unique_name("sim2real-assocmsg-doc-")
    ssm.create_document(
        Name=doc,
        DocumentType="Command",
        DocumentFormat="JSON",
        Content=json.dumps(
            {
                "schemaVersion": "1.2",
                "description": "Prints a fixed line.",
                "runtimeConfig": {
                    "aws:runShellScript": {
                        "properties": [{"id": "0.aws:runShellScript", "runCommand": ["echo ok"]}]
                    }
                },
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    instance_id = _launch(ctx, ec2, ssm)

    ssm.create_association(Name=doc, InstanceId=instance_id)
    ctx.on_cleanup(
        _teardown(
            lambda: ssm.delete_association(Name=doc, InstanceId=instance_id),
            "AssociationDoesNotExist",
        )
    )
    _status(ssm, doc, instance_id, ctx)

    def update(client, name: str, message: str):
        return client.update_association_status(
            Name=doc,
            InstanceId=instance_id,
            AssociationStatus={"Date": datetime.now(timezone.utc), "Name": name, "Message": message},
        )

    shortest = "a"
    update(ssm, "Failed", shortest)
    before = _status(ssm, doc, instance_id, ctx)
    assert (before.get("Name"), before.get("Message")) == ("Failed", shortest), (
        f"a one-character status message read back as {before!r}"
    )

    over = "m" * 1025
    got = _refused(lambda: update(ssm, "Success", over))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'associationStatus.message' failed to "
        "satisfy constraint: Member must have length less than or equal to 1024",
    )
    assert got == want, (
        f"a 1025-character status message gave {got[0]!r} with message {got[1][-160:]!r}"
    )

    got_empty = _refused(lambda: update(unchecked, "Success", ""))
    want_empty = (
        "ValidationException",
        "1 validation error detected: Value '' at 'associationStatus.message' failed to "
        "satisfy constraint: Member must have length greater than or equal to 1",
    )
    assert got_empty == want_empty, (
        f"an empty status message gave {got_empty!r}, expected {want_empty!r}"
    )

    kept = _status(ssm, doc, instance_id, ctx)
    assert (kept.get("Name"), kept.get("Message")) == ("Failed", shortest), (
        f"the refused updates changed the stored status to {kept!r}"
    )

    longest = "m" * 1024
    update(ssm, "Success", longest)
    after = _status(ssm, doc, instance_id, ctx)
    assert after.get("Name") == "Success", f"status name read back as {after.get('Name')!r}"
    assert after.get("Message") == longest, (
        f"a 1024-character message read back with length {len(after.get('Message') or '')}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
