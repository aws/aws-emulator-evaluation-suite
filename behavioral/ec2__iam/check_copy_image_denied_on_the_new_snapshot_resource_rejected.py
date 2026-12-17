"""copy-image-denied-on-the-new-snapshot-resource-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-image-denied-on-the-new-snapshot-resource-rejected"
GROUP = "overly-permissive"
SERVICES = ["ec2", "iam"]

_INLINE = "copy-scope"
_DENIED = "UnauthorizedOperation"
_DRY = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")
_GRANT_WAIT_S = 240.0


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {got!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _labels(kind: str, name: str) -> dict:
    return {"ResourceType": kind,
            "Tags": [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]}


def _document(denied_snapshot_arn: str | None) -> str:
    statements = [{"Effect": "Allow",
                   "Action": ["ec2:CopyImage", "ec2:CreateTags", "ec2:DescribeImages"],
                   "Resource": "*"}]
    if denied_snapshot_arn:
        statements.append({"Effect": "Deny", "Action": "ec2:CopyImage",
                           "Resource": denied_snapshot_arn})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _assume(sts, role_arn: str, session: str) -> dict:
    """Credentials for ``role_arn``; a new role's trust policy needs a moment to take effect."""
    delay = 2.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError("unreachable")


def _until(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last {value!r}")
        time.sleep(2.0)


def _drop_image(ec2, image_id: str) -> None:
    """Deregister an AMI and then delete the snapshots behind it."""
    images = ec2.describe_images(ImageIds=[image_id])["Images"]
    snapshots = [m["Ebs"]["SnapshotId"] for i in images for m in i.get("BlockDeviceMappings", [])
                 if "Ebs" in m and "SnapshotId" in m["Ebs"]]
    ec2.deregister_image(ImageId=image_id)
    for snap in snapshots:
        _teardown(lambda s=snap: ec2.delete_snapshot(SnapshotId=s),
                  "InvalidSnapshot.NotFound")()


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CopyImage is authorized against snapshot resources: a Deny on the Region's snapshot ARNs
    refuses the copy with UnauthorizedOperation, and without it the same copy produces a new AMI.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/copy-ami-permissions.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    name = ctx.unique_name("sim2real-xsvc-cpsnap-")
    copy_name = f"{name}-copy"
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])[0]
    volume = ec2.create_volume(AvailabilityZone=zone, Size=1, VolumeType="gp3",
                               TagSpecifications=[_labels("volume", name)])["VolumeId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_volume(VolumeId=volume), "InvalidVolume.NotFound"))
    assert volume.startswith("vol-"), f"CreateVolume returned {volume!r}"
    ec2.get_waiter("volume_available").wait(VolumeIds=[volume],
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    snapshot = ec2.create_snapshot(VolumeId=volume, Description=name,
                                   TagSpecifications=[_labels("snapshot", name)])["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_snapshot(SnapshotId=snapshot),
                             "InvalidSnapshot.NotFound"))
    assert snapshot.startswith("snap-"), f"CreateSnapshot returned {snapshot!r}"
    ec2.get_waiter("snapshot_completed").wait(SnapshotIds=[snapshot],
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 300})

    source = ec2.register_image(
        Name=name, Architecture="x86_64", VirtualizationType="hvm", EnaSupport=True,
        RootDeviceName="/dev/xvda",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda",
                              "Ebs": {"SnapshotId": snapshot, "VolumeType": "gp3",
                                      "DeleteOnTermination": True}}],
        TagSpecifications=[_labels("image", name)],
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda: ec2.deregister_image(ImageId=source), "InvalidAMIID.NotFound",
                             "InvalidAMIID.Unavailable"))
    assert source.startswith("ami-"), f"RegisterImage returned {source!r}"
    ec2.get_waiter("image_available").wait(ImageIds=[source],
                                           WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    snapshots_arn = f"arn:{partition}:ec2:{ctx.region}::snapshot/*"

    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]})
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_INLINE, PolicyDocument=_document(snapshots_arn))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_INLINE),
                             "NoSuchEntity"))
    creds = _assume(sts, role_arn, "copier")
    copier = ctx.client("ec2", creds=creds)
    session_arn = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]
    assert session_arn == f"arn:{partition}:sts::{ctx.account}:assumed-role/{name}/copier", (
        f"the restricted client signs as {session_arn!r}, not as the assumed role")

    def _copy(dry: bool):
        return copier.copy_image(
            SourceImageId=source, SourceRegion=ctx.region, Name=copy_name, DryRun=dry,
            TagSpecifications=[_labels("image", name), _labels("snapshot", name)])

    def _probe() -> tuple[str, str]:
        try:
            copier.describe_images(ImageIds=[source])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _DENIED:
                return "pending", ""
            raise
        return _error(lambda: _copy(True))

    # Positive control first: once the role can describe the source, its dry run is graded.
    code, message = _until(_probe, lambda r: r[0] != "pending", "the role's first grant",
                           _GRANT_WAIT_S)
    assert code == _DENIED, f"CopyImage with snapshots denied answered {code!r}"
    # The message carries an authorization id and an encoded blob minted per request.
    head, _, blob = message.partition(". Encoded authorization failure message: ")
    auth_id = head.rsplit(" ", 1)[-1]
    assert re.fullmatch(r"[a-z0-9]{8,64}", auth_id), f"authorization id {auth_id!r} in {message!r}"
    assert re.fullmatch(r"[A-Za-z0-9_-]+", blob), f"encoded failure message in {message!r}"
    assert message.startswith(
        f"You are not authorized to perform this operation. User: {session_arn} is not "
        f"authorized to perform: ec2:CopyImage on resource: {snapshots_arn} with an explicit "
        f"deny in an identity-based policy. Go to "
    ) and head.endswith(
        f"/{auth_id} for complete details, or call the GetRequestAuthorizationDetails API with "
        f"the following authorization id: {auth_id}"
    ), f"the refused dry-run CopyImage carried message {message!r}"

    absent = ec2.describe_images(Owners=["self"], Filters=[{"Name": "name", "Values": [copy_name]}])
    assert absent["Images"] == [], f"a refused copy left images {absent['Images']!r}"

    iam.put_role_policy(RoleName=name, PolicyName=_INLINE, PolicyDocument=_document(None))
    granted = _until(lambda: _error(lambda: _copy(True)), lambda r: r[0] != _DENIED,
                     "the Deny's removal taking effect", _GRANT_WAIT_S)
    assert granted == _DRY, f"with the Deny removed the dry-run copy answered {granted!r}"

    copied = _copy(False)["ImageId"]
    ctx.on_cleanup(_teardown(lambda: _drop_image(ec2, copied), "InvalidAMIID.NotFound",
                             "InvalidAMIID.Unavailable"))
    assert copied.startswith("ami-") and copied != source, f"CopyImage returned {copied!r}"
    ec2.get_waiter("image_available").wait(ImageIds=[copied],
                                           WaiterConfig={"Delay": 2, "MaxAttempts": 450})
    image = ec2.describe_images(ImageIds=[copied])["Images"][0]
    assert image["State"] == "available", f"the copied AMI ended {image['State']!r}"
    assert image["Name"] == copy_name, f"the copied AMI is named {image['Name']!r}"
    root = [m["Ebs"]["SnapshotId"] for m in image["BlockDeviceMappings"] if "Ebs" in m]
    assert len(root) == 1 and root[0] != snapshot and root[0].startswith("snap-"), (
        f"the copied AMI is backed by {root!r}; expected one new snapshot, not the source's")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
