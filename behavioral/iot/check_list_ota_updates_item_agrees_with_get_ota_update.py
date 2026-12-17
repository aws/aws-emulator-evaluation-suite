"""list-ota-updates-item-agrees-with-get-ota-update."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-ota-updates-item-agrees-with-get-ota-update"
GROUP = "relation"
SERVICES = ["iot"]

_IMAGE = b"firmware image 1.0.0 for the relation check\n"


def _guarded(fn, *gone: str):
    """Teardown running ``fn``; anything but the resource's own not-found codes raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _until(read, done, what: str, budget_s: float):
    """Poll ``read()`` every 2 s until ``done(value)``; raise naming ``what`` when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _state(iot, ota_id: str):
    """The update's status, or the (code, message) GetOTAUpdate answers once it is gone."""
    try:
        return iot.get_ota_update(otaUpdateId=ota_id)["otaUpdateInfo"]["otaUpdateStatus"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _remove_update(iot, ota_id: str, budget_s: float) -> None:
    """Delete the update with its job and wait until GetOTAUpdate no longer finds it."""
    try:
        iot.delete_ota_update(otaUpdateId=ota_id, forceDeleteAWSJob=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _state(iot, ota_id), lambda s: isinstance(s, tuple),
           f"deletion of OTA update {ota_id}", budget_s)


def _delete_role_after(iot, iam, role: str, ota_id: str) -> None:
    """Delete the role and its grant only once the update that acts through it is gone."""
    left = _state(iot, ota_id)
    if not isinstance(left, tuple):
        raise AssertionError(f"role {role} kept: OTA update {ota_id} still exists as {left!r}")
    for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName="ota"),
                 lambda: iam.delete_role(RoleName=role)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _listed(iot, ota_id: str, **filters) -> list[dict]:
    """Every ListOTAUpdates item carrying ``ota_id``, across all pages."""
    hits, token = [], None
    for _ in range(100):
        kwargs = dict(filters)
        if token:
            kwargs["nextToken"] = token
        resp = iot.list_ota_updates(**kwargs)
        hits.extend(u for u in resp["otaUpdates"] if u["otaUpdateId"] == ota_id)
        token = resp.get("nextToken")
        if not token:
            return hits
    raise AssertionError("ListOTAUpdates kept paging past 100 pages")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The ListOTAUpdates item for an OTA update carries the same otaUpdateId, otaUpdateArn and
    creationDate as GetOTAUpdate, also under a status filter, and both drop it once deleted.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_OTAUpdateSummary.html
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-ota-rel-")
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_guarded(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="image.bin", Body=_IMAGE)
    ctx.on_cleanup(_guarded(lambda: s3.delete_object(Bucket=bucket, Key="image.bin"),
                            "NoSuchBucket", "NoSuchKey"))

    role = ctx.unique_name("sim2real-iot-ota-rel-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"}, "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ota_id = ctx.unique_name("sim2real-ota-rel-")
    ctx.on_cleanup(lambda: _delete_role_after(iot, iam, role, ota_id))
    grant = {"Version": "2012-10-17", "Statement": [
        # The update creates its job, and deleting the update deletes that job, both as this role.
        {"Effect": "Allow", "Action": ["iot:CreateJob", "iot:DescribeJob", "iot:DeleteJob"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
        # The update hands this same role to the job it creates.
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": role_arn},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="ota", PolicyDocument=json.dumps(grant))

    thing = ctx.unique_name("sim2real-ota-rel-dev-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_guarded(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    # fixed-wait: AWS IoT assumes the new role asynchronously and IAM exposes no readiness signal.
    time.sleep(10)

    iot.create_ota_update(
        otaUpdateId=ota_id,
        description="relation between the listing and the update record",
        targets=[thing_arn],
        targetSelection="SNAPSHOT",
        protocols=["HTTP"],
        files=[{"fileName": "image.bin",
                "fileLocation": {"s3Location": {"bucket": bucket, "key": "image.bin"}}}],
        roleArn=role_arn,
    )
    ctx.on_cleanup(lambda: _remove_update(iot, ota_id, 45))

    info = _until(lambda: iot.get_ota_update(otaUpdateId=ota_id)["otaUpdateInfo"],
                  lambda i: i["otaUpdateStatus"] in ("CREATE_COMPLETE", "CREATE_FAILED"),
                  "a terminal create status", 120)
    assert info["otaUpdateStatus"] == "CREATE_COMPLETE", (
        f"the OTA update ended {info['otaUpdateStatus']!r}: {info.get('errorInfo')!r}"
    )

    items = _until(lambda: _listed(iot, ota_id), bool, "the update in ListOTAUpdates", 60)
    assert len(items) == 1, f"ListOTAUpdates returned the update {len(items)} times"
    item = items[0]
    for field in ("otaUpdateId", "otaUpdateArn", "creationDate"):
        assert item[field] == info[field], (
            f"{field}: ListOTAUpdates has {item[field]!r}, GetOTAUpdate has {info[field]!r}"
        )
    assert item["otaUpdateArn"] == f"arn:aws:iot:{ctx.region}:{ctx.account}:otaupdate/{ota_id}", (
        "the listed otaUpdateArn does not name the update in this account and Region"
    )

    complete = _listed(iot, ota_id, otaUpdateStatus="CREATE_COMPLETE")
    assert complete == [item], (
        f"filtered by CREATE_COMPLETE the listing returned {len(complete)} matching item(s)"
    )
    failed = _listed(iot, ota_id, otaUpdateStatus="CREATE_FAILED")
    assert failed == [], f"filtered by CREATE_FAILED the listing returned {len(failed)} item(s)"

    job_id = info.get("awsIotJobId")
    assert job_id == f"AFR_OTA-{ota_id}", (
        f"GetOTAUpdate awsIotJobId was {job_id!r}, expected the AFR_OTA- prefix before the update id"
    )
    iot.cancel_job(jobId=job_id, force=True)
    _until(lambda: iot.describe_job(jobId=job_id)["job"]["status"], lambda s: s == "CANCELED",
           "the OTA job cancellation", 60)
    _remove_update(iot, ota_id, 180)
    gone = _state(iot, ota_id)
    assert isinstance(gone, tuple) and gone[0] == "ResourceNotFoundException", (
        f"GetOTAUpdate on the deleted update answered {gone!r}"
    )
    message = gone[1]
    # The message wraps the update id the request named in fixed text.
    assert message.startswith("Requested otaUpdateJob ") and message.endswith(" does not exist"), (
        f"GetOTAUpdate on the deleted update answered the message {message!r}"
    )
    assert ota_id in message, f"the not-found message {message!r} does not name the update id"
    after = _until(lambda: _listed(iot, ota_id), lambda hits: hits == [],
                   "the deleted update leaving ListOTAUpdates", 60)
    assert after == [], f"ListOTAUpdates still lists the deleted update {len(after)} time(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
