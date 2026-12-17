"""ota-updates-small-pages-concatenate-to-full-listing."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ota-updates-small-pages-concatenate-to-full-listing"
GROUP = "pagination"
SERVICES = ["iot"]

_PAGE = 2


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ota_status(iot, ota_id):
    """The update's status, or None once GetOTAUpdate no longer finds it."""
    try:
        return iot.get_ota_update(otaUpdateId=ota_id)["otaUpdateInfo"]["otaUpdateStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_ota(iot, ota_id, budget_s=150.0):
    """Delete the update with its job and wait until GetOTAUpdate stops finding it."""
    try:
        iot.delete_ota_update(otaUpdateId=ota_id, forceDeleteAWSJob=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    status = _ota_status(iot, ota_id)
    while status is not None:
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"OTA update {ota_id} still present with status {status!r}")
        time.sleep(2)
        status = _ota_status(iot, ota_id)


def _empty_bucket(s3, bucket):
    for item in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _create_ota(iot, **kwargs):
    """CreateOTAUpdate, retried a bounded number of times while the new role propagates."""
    for attempt in range(8):
        try:
            return iot.create_ota_update(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _wait_assumable(sts, role_arn, streak=6):
    """Poll AssumeRole as this account until the new role's trust holds on ``streak`` reads in a row."""
    held = 0
    for attempt in range(25):
        try:
            sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-trust-probe",
                            DurationSeconds=900)
            held += 1
            if held == streak:
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 24:
                raise
            held = 0
        time.sleep(2)
    raise AssertionError(f"role trust held on only {held} consecutive AssumeRole reads")


def _pages(iot, page_size=None):
    """Every page of ListOTAUpdates, as lists of summaries, following nextToken to the end."""
    pages = []
    token = None
    while True:
        kwargs = {}
        if page_size:
            kwargs["maxResults"] = page_size
        if token:
            kwargs["nextToken"] = token
        resp = iot.list_ota_updates(**kwargs)
        pages.append(resp["otaUpdates"])
        token = resp.get("nextToken")
        if not token:
            return pages


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListOTAUpdates read in pages of two returns each of three created updates once, with the
    summary an unpaged listing returns for it, no id twice and no page larger than maxResults.
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    tagset = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-ota-pages-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="image.bin", Body=b"sim2real image payload")

    role_name = ctx.unique_name("sim2real-ota-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
             "Action": "sts:AssumeRole"},
            {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "sts:AssumeRole"},
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=tagset,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    perms = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["iot:CreateJob", "iot:DescribeJob", "iot:CancelJob",
                                           "iot:DeleteJob", "iot:DeleteJobExecution"],
             "Resource": "*"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:GetBucketLocation", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": ["iam:GetRole", "iam:PassRole"], "Resource": role_arn},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="ota", PolicyDocument=json.dumps(perms))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="ota"), "NoSuchEntity"
    ))

    thing = ctx.unique_name("sim2real-ota-thing-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))
    # A role IoT cannot yet assume fails the update after it is accepted; wait for the trust.
    _wait_assumable(ctx.client("sts"), role_arn)

    own = []
    for _ in range(3):
        ota_id = ctx.unique_name("sim2real-ota-")
        _create_ota(
            iot,
            otaUpdateId=ota_id,
            targets=[thing_arn],
            targetSelection="SNAPSHOT",
            protocols=["HTTP"],
            roleArn=role_arn,
            files=[{"fileName": "image.bin",
                    "fileLocation": {"s3Location": {"bucket": bucket, "key": "image.bin"}}}],
        )
        ctx.on_cleanup(lambda oid=ota_id: _remove_ota(iot, oid, budget_s=45.0))
        own.append(ota_id)
        deadline = time.monotonic() + 120
        status = _ota_status(iot, ota_id)
        while status in ("CREATE_PENDING", "CREATE_IN_PROGRESS") and time.monotonic() < deadline:
            time.sleep(2)
            status = _ota_status(iot, ota_id)
        if status != "CREATE_COMPLETE":
            info = iot.get_ota_update(otaUpdateId=ota_id)["otaUpdateInfo"].get("errorInfo")
            raise AssertionError(f"OTA update {len(own)} of 3 settled at {status!r}: {info!r}")

    deadline = time.monotonic() + 60
    full = [s for page in _pages(iot) for s in page]
    while not set(own) <= {s["otaUpdateId"] for s in full} and time.monotonic() < deadline:
        time.sleep(2)
        full = [s for page in _pages(iot) for s in page]
    unpaged = {s["otaUpdateId"]: s for s in full if s["otaUpdateId"] in own}
    assert set(unpaged) == set(own), f"unpaged listing held {sorted(unpaged)!r} of {sorted(own)!r}"

    paged = _pages(iot, page_size=_PAGE)
    sizes = [len(p) for p in paged]
    assert all(n <= _PAGE for n in sizes), f"page sizes {sizes!r} exceed maxResults={_PAGE}"
    assert len(paged) >= 2, f"three updates in pages of {_PAGE} came back in {len(paged)} page(s)"
    ids = [s["otaUpdateId"] for page in paged for s in page]
    repeated = sorted({i for i in ids if ids.count(i) > 1})
    assert not repeated, f"updates listed on more than one page: {repeated!r}"
    paged_own = {s["otaUpdateId"]: s for page in paged for s in page if s["otaUpdateId"] in own}
    assert set(paged_own) == set(own), f"paged listing held {sorted(paged_own)!r} of {sorted(own)!r}"
    for ota_id in own:
        assert paged_own[ota_id] == unpaged[ota_id], (
            f"summary of {ota_id} differs: paged {paged_own[ota_id]!r}, unpaged {unpaged[ota_id]!r}"
        )
        assert paged_own[ota_id]["otaUpdateArn"].endswith(f":otaupdate/{ota_id}"), (
            f"summary ARN {paged_own[ota_id]['otaUpdateArn']!r} does not name its own id"
        )

    for ota_id in own:
        _remove_ota(iot, ota_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
