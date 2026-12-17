"""put-image-with-a-mismatched-image-digest-rejected-and-event-history-records-its-error."""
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

CHECK = "put-image-with-a-mismatched-image-digest-rejected-and-event-history-records-its-error"
GROUP = "audit"
SERVICES = ["cloudtrail", "ecr"]

# Event history usually shows a management event within about five minutes and promises
# fifteen; the wait leaves headroom over that.
_HISTORY_WAIT_S = 1080.0
_FIRST_POLL_S = 2.0
_MAX_POLL_S = 30.0
_OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
_OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
_OCI_LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes and raises on the rest."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """The (code, message) a refused call raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _digest(blob: bytes) -> str:
    return "sha256:" + hashlib.sha256(blob).hexdigest()


def _layer(text: str) -> tuple[bytes, bytes]:
    """A gzipped tar holding one file with ``text``, and the uncompressed tar."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        data = text.encode()
        info = tarfile.TarInfo("note.txt")
        info.size = len(data)
        info.mtime = 0
        tar.addfile(info, io.BytesIO(data))
    plain = raw.getvalue()
    return gzip.compress(plain, mtime=0), plain


def _upload_blob(ecr, repo: str, blob: bytes) -> str:
    """Push ``blob`` through the layer-upload API in one part and return its digest."""
    upload = ecr.initiate_layer_upload(repositoryName=repo)
    ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload["uploadId"], partFirstByte=0,
        partLastByte=len(blob) - 1, layerPartBlob=blob,
    )
    done = ecr.complete_layer_upload(
        repositoryName=repo, uploadId=upload["uploadId"], layerDigests=[_digest(blob)]
    )
    assert done["layerDigest"] == _digest(blob), (
        f"CompleteLayerUpload reported digest {done['layerDigest']!r}, expected {_digest(blob)!r}"
    )
    return done["layerDigest"]


def _manifest(config: bytes, layer: bytes, title: str) -> str:
    return json.dumps({
        "schemaVersion": 2,
        "mediaType": _OCI_MANIFEST,
        "config": {"mediaType": _OCI_CONFIG, "digest": _digest(config), "size": len(config)},
        "layers": [{"mediaType": _OCI_LAYER, "digest": _digest(layer), "size": len(layer)}],
        "annotations": {"org.opencontainers.image.title": title},
    }, separators=(",", ":"), sort_keys=True)


def _put_image_events(ct, repo: str, start: datetime.datetime) -> list[dict]:
    """Every PutImage event history holds for ``repo`` since ``start``, all pages read."""
    found = []
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "PutImage"}],
        StartTime=start,
    )
    for page in pages:
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if (record.get("requestParameters") or {}).get("repositoryName") == repo:
                found.append(record)
    return found


def _await_events(ctx, ct, repo: str, start: datetime.datetime, want: int) -> list[dict]:
    """Poll event history until ``want`` PutImage events for ``repo`` are visible."""
    left = ctx.time_left()
    budget = _HISTORY_WAIT_S if left is None else min(_HISTORY_WAIT_S, left - 90.0)
    deadline = time.monotonic() + budget
    pause = _FIRST_POLL_S
    while True:
        events = _put_image_events(ct, repo, start)
        if len(events) >= want:
            return events
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history showed {len(events)} of {want} PutImage events for the "
                f"repository after {budget:.0f} s"
            )
        time.sleep(pause)
        pause = min(pause * 2, _MAX_POLL_S)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "plane:control")
def run(ctx) -> None:
    """PutImage naming an imageDigest other than its manifest's sha256 is refused and stores no tag;
    the true digest is accepted, and event history records both pushes with the refusal's code.
    """
    ecr = ctx.client("ecr")
    ct = ctx.client("cloudtrail")
    repo = ctx.unique_name("sim2real-xsvc-dig")
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=repo, force=True),
        "RepositoryNotFoundException",
    ))

    gz, plain = _layer(f"bytes pushed to {repo}\n")
    config = json.dumps({
        "architecture": "arm64", "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": [_digest(plain)]},
    }, separators=(",", ":"), sort_keys=True).encode()
    _upload_blob(ecr, repo, config)
    _upload_blob(ecr, repo, gz)

    manifest = _manifest(config, gz, "pinned")
    true_digest = _digest(manifest.encode())
    wrong_digest = _digest(manifest.encode() + b"\n")

    message = (
        f"The image with digest '{wrong_digest}' in repository '{repo}' and registry ID "
        f"'{ctx.account}' does not match the image digest that Amazon ECR has calculated."
    )
    got = _refusal(lambda: ecr.put_image(
        repositoryName=repo, imageManifest=manifest, imageManifestMediaType=_OCI_MANIFEST,
        imageTag="pinned", imageDigest=wrong_digest,
    ))
    assert got == ("ImageDigestDoesNotMatchException", message), (
        f"a push declaring a digest other than the manifest's answered {got!r}"
    )
    absent = ecr.batch_get_image(repositoryName=repo, imageIds=[{"imageTag": "pinned"}])
    assert absent["images"] == [] and [f["failureCode"] for f in absent["failures"]] == [
        "ImageNotFound"
    ], f"the refused push left a readable tag or answered otherwise: {absent!r}"

    pushed = ecr.put_image(
        repositoryName=repo, imageManifest=manifest, imageManifestMediaType=_OCI_MANIFEST,
        imageTag="pinned", imageDigest=true_digest,
    )["image"]
    assert pushed["imageId"] == {"imageDigest": true_digest, "imageTag": "pinned"}, (
        f"PutImage with the manifest's own digest answered imageId {pushed['imageId']!r}"
    )
    listed = [
        (i.get("imageDigest"), i.get("imageTag"))
        for page in ecr.get_paginator("list_images").paginate(repositoryName=repo)
        for i in page["imageIds"]
    ]
    assert listed == [(true_digest, "pinned")], f"ListImages after the pushes returned {listed!r}"

    events = _await_events(ctx, ct, repo, start, 2)
    seen = sorted(
        (
            (e["requestParameters"].get("imageDigest"), e.get("errorCode"),
             e.get("errorMessage"), e["eventSource"], e["readOnly"])
            for e in events
        ),
        key=lambda row: row[1] or "",
    )
    assert seen == [
        (true_digest, None, None, "ecr.amazonaws.com", False),
        (wrong_digest, "ImageDigestDoesNotMatchException", message, "ecr.amazonaws.com", False),
    ], f"event history recorded the pushes as {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
