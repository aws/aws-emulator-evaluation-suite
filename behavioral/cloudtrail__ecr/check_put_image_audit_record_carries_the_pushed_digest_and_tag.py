"""put-image-audit-record-carries-the-pushed-digest-and-tag."""
from __future__ import annotations

import datetime
import gzip
import hashlib
import io
import json
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-image-audit-record-carries-the-pushed-digest-and-tag"
GROUP = "eventing"
SERVICES = ["cloudtrail", "ecr"]

_OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
_OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
_OCI_LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
# CloudTrail delivers management events to LookupEvents within minutes, not at once.
_TRAIL_BUDGET_S = 900.0
_PAGE_LIMIT = 30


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


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _layer_bytes(text: str) -> tuple[bytes, bytes]:
    """A one-file tar (uncompressed) and its gzip, both reproducible byte for byte."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        body = text.encode()
        info = tarfile.TarInfo("audit/marker.txt")
        info.size = len(body)
        info.mtime = 0
        tar.addfile(info, io.BytesIO(body))
    plain = raw.getvalue()
    return plain, gzip.compress(plain, mtime=0)


def _upload_blob(ecr, repo: str, blob: bytes) -> str:
    """Upload ``blob`` through the layer-upload API and return its digest."""
    digest = _sha(blob)
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload, partFirstByte=0,
        partLastByte=len(blob) - 1, layerPartBlob=blob,
    )
    done = ecr.complete_layer_upload(
        repositoryName=repo, uploadId=upload, layerDigests=[digest]
    )
    assert done["layerDigest"] == digest, (
        f"CompleteLayerUpload reported digest {done['layerDigest']!r}, expected {digest!r}"
    )
    return digest


def _manifest(ecr, repo: str, note: str) -> str:
    plain, packed = _layer_bytes(f"pushed by {CHECK}: {note}\n")
    config = json.dumps(
        {
            "architecture": "amd64",
            "os": "linux",
            "config": {"Labels": {"note": note}},
            "rootfs": {"type": "layers", "diff_ids": [_sha(plain)]},
        },
        sort_keys=True,
    ).encode()
    return json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": _OCI_MANIFEST,
            "config": {"mediaType": _OCI_CONFIG, "size": len(config),
                       "digest": _upload_blob(ecr, repo, config)},
            "layers": [{"mediaType": _OCI_LAYER, "size": len(packed),
                        "digest": _upload_blob(ecr, repo, packed)}],
        },
        sort_keys=True,
    )


def _put_image_records(ct, since) -> list[dict]:
    records: list[dict] = []
    kwargs = {
        "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": "PutImage"}],
        "StartTime": since,
    }
    for _ in range(_PAGE_LIMIT):
        page = ct.lookup_events(**kwargs)
        records.extend(json.loads(e["CloudTrailEvent"]) for e in page["Events"])
        if not page.get("NextToken"):
            return records
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError(f"LookupEvents for PutImage did not end within {_PAGE_LIMIT} pages")


def _await_record(ctx, ct, since, repo: str) -> dict:
    """Poll LookupEvents until the PutImage record naming ``repo`` arrives."""
    left = ctx.time_left()
    budget = _TRAIL_BUDGET_S if left is None else min(_TRAIL_BUDGET_S, left - 90.0)
    deadline = time.monotonic() + budget
    while True:
        for rec in _put_image_records(ct, since):
            if (rec.get("requestParameters") or {}).get("repositoryName") == repo:
                return rec
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"no PutImage CloudTrail record for the repository within {budget:.0f}s"
            )
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """The CloudTrail record of a successful PutImage carries, in its responseElements, the image
    id ECR returned: the digest it computed for the manifest and the tag that was pushed.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/logging-using-cloudtrail.html
    """
    ecr = ctx.client("ecr")
    ct = ctx.client("cloudtrail")
    repo = ctx.unique_name("sim2real-xsvc-audit-")
    tag = "release-7"

    ecr.create_repository(
        repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=repo, force=True),
        "RepositoryNotFoundException",
    ))

    manifest = _manifest(ecr, repo, "audited")
    expected_digest = _sha(manifest.encode())
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    pushed = ecr.put_image(
        repositoryName=repo, imageManifest=manifest,
        imageManifestMediaType=_OCI_MANIFEST, imageTag=tag,
    )["image"]
    assert pushed["imageId"] == {"imageDigest": expected_digest, "imageTag": tag}, (
        f"PutImage returned imageId {pushed['imageId']!r}, expected digest {expected_digest!r} "
        f"and tag {tag!r}"
    )

    rec = _await_record(ctx, ct, since, repo)
    assert rec["eventSource"] == "ecr.amazonaws.com", (
        f"eventSource is {rec['eventSource']!r}, expected 'ecr.amazonaws.com'"
    )
    assert rec["eventName"] == "PutImage", f"eventName is {rec['eventName']!r}"
    assert "errorCode" not in rec, f"a successful push was audited with {rec.get('errorCode')!r}"
    assert rec["readOnly"] is False, f"readOnly is {rec.get('readOnly')!r}, expected False"
    assert rec["recipientAccountId"] == ctx.account, (
        "recipientAccountId is not the account that pushed the image"
    )
    assert rec["requestParameters"]["imageTag"] == tag, (
        f"requestParameters.imageTag is {rec['requestParameters'].get('imageTag')!r}"
    )

    image = (rec.get("responseElements") or {}).get("image")
    assert image is not None, (
        f"responseElements carries no image: {rec.get('responseElements')!r}"
    )
    assert image["imageId"] == {"imageDigest": expected_digest, "imageTag": tag}, (
        f"responseElements.image.imageId is {image.get('imageId')!r}, expected digest "
        f"{expected_digest!r} and tag {tag!r}"
    )
    assert image["repositoryName"] == repo, (
        f"responseElements.image.repositoryName is {image.get('repositoryName')!r}"
    )
    assert image["registryId"] == ctx.account, (
        "responseElements.image.registryId is not the pushing account"
    )

    # The audited digest names the image the registry serves under that tag.
    got = ecr.batch_get_image(repositoryName=repo, imageIds=[{"imageTag": tag}])
    assert got["failures"] == [], f"BatchGetImage failed: {got['failures']!r}"
    served = got["images"][0]["imageId"]["imageDigest"]
    assert served == image["imageId"]["imageDigest"], (
        f"the tag serves {served!r}, but CloudTrail audited {image['imageId']['imageDigest']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
