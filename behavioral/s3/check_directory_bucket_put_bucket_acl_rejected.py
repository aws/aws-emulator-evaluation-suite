"""directory-bucket-put-bucket-acl-rejected."""
from __future__ import annotations

import re

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-put-bucket-acl-rejected"
GROUP = "directory-buckets"
SERVICES = ["s3"]

_EXPECTED_CODE = "NotImplemented"
_EXPECTED_MESSAGE = "The information you provided implies functionality that is not implemented."


def _refusal(fn):
    """(Error.Code, Error.Message) of the ClientError ``fn()`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _gone_ok(undo, *codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _drain_directory_bucket(s3_data, s3_ctl, name):
    """Directory buckets hold no versions, so a plain listing finds every object."""
    for page in s3_data.get_paginator("list_objects_v2").paginate(Bucket=name):
        for item in page.get("Contents") or []:
            s3_data.delete_object(Bucket=name, Key=item["Key"])
    s3_ctl.delete_bucket(Bucket=name)


def _drain_bucket(s3, name):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        for item in page.get("Contents") or []:
            s3.delete_object(Bucket=name, Key=item["Key"])
    s3.delete_bucket(Bucket=name)


def _make_directory_bucket(ctx, s3_data, s3_ctl):
    """A directory bucket in the first zone of the Region that serves S3 Express One Zone."""
    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                 {"Name": "state", "Values": ["available"]}]
    )["AvailabilityZones"]
    zone_ids = sorted(z["ZoneId"] for z in zones)
    assert zone_ids, f"the Region {ctx.region!r} listed no available zones"
    stem = ctx.unique_name("sim2real-dacl-")
    refusals = []
    for zone_id in zone_ids:
        name = f"{stem}--{zone_id}--x-s3"
        try:
            s3_ctl.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                    "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            )
        except ClientError as exc:
            refusals.append((zone_id, exc.response["Error"].get("Code")))
            continue
        ctx.on_cleanup(_gone_ok(lambda n=name: _drain_directory_bucket(s3_data, s3_ctl, n),
                                "NoSuchBucket"))
        return name
    raise AssertionError(f"no zone accepted a directory bucket: {refusals!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketAcl on a directory bucket is refused, since its ACLs stay disabled, while the same
    grant on a general purpose bucket that has ACLs enabled is stored and read back.
    """
    s3 = ctx.client("s3")
    s3_ctl = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))

    gp = ctx.unique_name("sim2real-gpacl-")
    params = {"Bucket": gp, "ObjectOwnership": "ObjectWriter"}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_gone_ok(lambda: _drain_bucket(s3, gp), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=gp, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    owner_id = s3.get_bucket_acl(Bucket=gp)["Owner"]["ID"]
    assert re.fullmatch(r"[0-9a-f]{64}", owner_id or ""), (
        f"the bucket owner id is not a 64-hex canonical user id (length {len(owner_id or '')})"
    )
    grant = f"id={owner_id}"

    s3.put_bucket_acl(Bucket=gp, GrantFullControl=grant, GrantRead=grant)
    stored = {
        (g["Grantee"].get("ID"), g["Permission"])
        for g in s3.get_bucket_acl(Bucket=gp)["Grants"]
    }
    assert (owner_id, "READ") in stored, (
        f"the general purpose bucket did not keep the READ grant; its grants are {sorted(stored)!r}"
    )

    directory = _make_directory_bucket(ctx, s3, s3_ctl)
    s3.put_object(Bucket=directory, Key="probe.txt", Body=b"directory bucket payload")

    code, message = _refusal(
        lambda: s3_ctl.put_bucket_acl(Bucket=directory, GrantFullControl=grant, GrantRead=grant)
    )
    assert (code, message) == (_EXPECTED_CODE, _EXPECTED_MESSAGE), (
        f"PutBucketAcl on a directory bucket answered {(code, message)!r}"
    )

    # Directory buckets offer no ACL reader (GetBucketAcl is unsupported on them), so the object
    # read through the session data plane is the consequence check after the refusal.
    body = s3.get_object(Bucket=directory, Key="probe.txt")["Body"].read()
    assert body == b"directory bucket payload", (
        f"the directory bucket no longer serves its object after the refused ACL: {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
