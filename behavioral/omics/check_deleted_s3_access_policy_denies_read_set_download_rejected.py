"""deleted-s3-access-policy-denies-read-set-download-rejected."""
from __future__ import annotations

import gzip
import json
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-s3-access-policy-denies-read-set-download-rejected"
GROUP = "data-plane"
SERVICES = ["omics"]

_INGEST_WAIT_S = 600
_POLICY_WAIT_S = 600
_STORE_DELETE_WAIT_S = 240

_READS = b"@r1\nGATTACAGATTACA\n+\nIIIIIIIIIIIIII\n@r2\nCCGGTTAACCGGTT\n+\nIIIIIIIIIIIIII\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _delete_store(omics, store_id: str) -> None:
    """Delete the store once its read sets are gone; a store still holding one answers Conflict."""
    deadline = time.monotonic() + _STORE_DELETE_WAIT_S
    delay = 2.0
    for _ in range(10):
        try:
            omics.delete_sequence_store(id=store_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or time.monotonic() + delay > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError(f"sequence store {store_id} still refused deletion after 10 attempts")


def _owner_read_policy(account: str, ap_arn: str, store_id: str) -> str:
    prefix = f"{account}/sequenceStore/{store_id}/"
    owner = {"AWS": f"arn:aws:iam::{account}:root"}
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "OwnerReads",
                    "Effect": "Allow",
                    "Principal": owner,
                    "Action": ["s3:GetObject", "s3:GetObjectTagging"],
                    "Resource": f"{ap_arn}/object/{prefix}*",
                },
                {
                    "Sid": "OwnerLists",
                    "Effect": "Allow",
                    "Principal": owner,
                    "Action": "s3:ListBucket",
                    "Resource": ap_arn,
                    "Condition": {"StringLike": {"s3:prefix": f"{prefix}*"}},
                },
            ],
        }
    )


def _wait(read, done, what: str, ctx, cap_s: float):
    """Poll ``read()`` until ``done(result)``, backing off from 2 s to 15 s, within the time left."""
    budget_s = min(cap_s, max(30.0, ctx.time_left() - 120))
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {result!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _s3_get(s3, bucket: str, key: str):
    """``("ok", bytes)`` for a served object, ``(code, message)`` for a refusal."""
    try:
        return "ok", s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once a sequence store's S3 access policy is deleted its access point refuses a read-set download
    that HealthOmics still serves by API; putting an owner read policy back restores the S3 download.
    """
    omics = ctx.client("omics")
    s3 = ctx.client("s3")
    account = ctx.client("sts").get_caller_identity()["Account"]

    store = omics.create_sequence_store(
        name=ctx.unique_name("sim2real-behav-store-"), tags={"sim2real": "true"}
    )
    store_id = store["id"]
    ctx.on_cleanup(lambda sid=store_id: _delete_store(omics, sid))
    assert store_id.isdigit() and 10 <= len(store_id) <= 36, f"store id has shape {len(store_id)} chars"
    ap_arn = store["s3Access"]["s3AccessPointArn"]
    assert ap_arn.startswith("arn:aws:s3:") and ":accesspoint/" in ap_arn, (
        f"store access point is not an S3 access point ARN: {ap_arn.split(':')[:3]!r}"
    )

    payload = gzip.compress(_READS, mtime=0)
    upload_id = omics.create_multipart_read_set_upload(
        sequenceStoreId=store_id,
        sourceFileType="FASTQ",
        subjectId="subject-a",
        sampleId="sample-a",
        name=ctx.unique_name("sim2real-behav-reads-"),
        tags={"sim2real": "true"},
    )["uploadId"]
    completed: list[str] = []
    ctx.on_cleanup(
        lambda uid=upload_id: completed
        or omics.abort_multipart_read_set_upload(sequenceStoreId=store_id, uploadId=uid)
    )
    part = omics.upload_read_set_part(
        sequenceStoreId=store_id, uploadId=upload_id, partSource="SOURCE1", partNumber=1, payload=payload
    )
    read_set_id = omics.complete_multipart_read_set_upload(
        sequenceStoreId=store_id,
        uploadId=upload_id,
        parts=[{"partNumber": 1, "partSource": "SOURCE1", "checksum": part["checksum"]}],
    )["readSetId"]
    completed.append(read_set_id)
    ctx.on_cleanup(
        _teardown(
            lambda rid=read_set_id: omics.batch_delete_read_set(sequenceStoreId=store_id, ids=[rid]),
            "ResourceNotFoundException",
        )
    )
    assert read_set_id.isdigit() and 10 <= len(read_set_id) <= 36, (
        f"read set id has shape {len(read_set_id)} chars"
    )

    meta = _wait(
        lambda: omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id),
        lambda m: m["status"] not in ("PROCESSING_UPLOAD", "ACTIVATING"),
        "read set leaving upload processing",
        ctx,
        _INGEST_WAIT_S,
    )
    assert meta["status"] == "ACTIVE", f"read set ended {meta['status']!r}: {meta.get('statusMessage')!r}"
    uri = urlparse(meta["files"]["source1"]["s3Access"]["s3Uri"])
    assert uri.scheme == "s3", f"read set file URI scheme is {uri.scheme!r}"
    key = uri.path.lstrip("/")
    assert key.startswith(f"{account}/sequenceStore/{store_id}/readSet/{read_set_id}/"), (
        f"read set object key does not sit under its store and read set prefix: {key!r}"
    )

    # Positive control: the default policy lets the owner download the object through the access point.
    served = _wait(lambda: _s3_get(s3, ap_arn, key), lambda r: r[0] == "ok", "S3 read under the default policy", ctx, _POLICY_WAIT_S)
    assert served[1] == payload, f"access point served {len(served[1])} bytes, not the {len(payload)} uploaded"

    omics.delete_s3_access_policy(s3AccessPointArn=ap_arn)
    gone = _refusal(lambda: omics.get_s3_access_policy(s3AccessPointArn=ap_arn))
    assert gone == ("ResourceNotFoundException", "The specified s3 access policy does not exist."), (
        f"reading the deleted access policy answered {gone!r}"
    )

    denied = _wait(lambda: _s3_get(s3, ap_arn, key), lambda r: r[0] != "ok", "S3 refusal without an access policy", ctx, _POLICY_WAIT_S)
    assert denied == ("AccessDenied", "Access Denied"), f"download without an access policy answered {denied!r}"

    via_api = omics.get_read_set(sequenceStoreId=store_id, id=read_set_id, partNumber=1)["payload"].read()
    assert via_api == payload, "GetReadSet stopped serving the uploaded bytes when only S3 access changed"

    omics.put_s3_access_policy(s3AccessPointArn=ap_arn, s3AccessPolicy=_owner_read_policy(account, ap_arn, store_id))
    restored = _wait(lambda: _s3_get(s3, ap_arn, key), lambda r: r[0] == "ok", "S3 read after the policy was restored", ctx, _POLICY_WAIT_S)
    assert restored[1] == payload, f"restored download served {len(restored[1])} bytes, not {len(payload)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
