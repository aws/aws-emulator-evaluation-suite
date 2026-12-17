"""put-image-over-an-immutable-tag-rejected-and-event-history-records-both-pushes."""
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

CHECK = "put-image-over-an-immutable-tag-rejected-and-event-history-records-both-pushes"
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
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutImage answers the pushed tag and the manifest's own digest; a second manifest under that
    tag in an IMMUTABLE repository is refused and leaves the tag, and event history records the
    accepted and refused pushes with the refusal's error code and message.
    """
    ecr = ctx.client("ecr")
    ct = ctx.client("cloudtrail")
    repo = ctx.unique_name("sim2real-xsvc-imm")
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    ecr.create_repository(
        repositoryName=repo, imageTagMutability="IMMUTABLE",
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=repo, force=True),
        "RepositoryNotFoundException",
    ))

    gz, plain = _layer(f"content written for {repo}\n")
    config = json.dumps({
        "architecture": "amd64", "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": [_digest(plain)]},
        "config": {},
    }, separators=(",", ":"), sort_keys=True).encode()
    _upload_blob(ecr, repo, config)
    _upload_blob(ecr, repo, gz)

    first = _manifest(config, gz, "first")
    second = _manifest(config, gz, "second")
    first_digest, second_digest = _digest(first.encode()), _digest(second.encode())

    pushed = ecr.put_image(
        repositoryName=repo, imageManifest=first, imageManifestMediaType=_OCI_MANIFEST,
        imageTag="release",
    )["image"]
    assert pushed["imageId"] == {"imageDigest": first_digest, "imageTag": "release"}, (
        f"PutImage answered imageId {pushed['imageId']!r}, expected the manifest's sha256 "
        f"{first_digest!r} under tag 'release'"
    )
    assert pushed["repositoryName"] == repo, (
        f"PutImage named repository {pushed['repositoryName']!r}"
    )
    assert pushed["registryId"] == ctx.account, "PutImage named a registry other than the caller's"

    code, message = _refusal(lambda: ecr.put_image(
        repositoryName=repo, imageManifest=second, imageManifestMediaType=_OCI_MANIFEST,
        imageTag="release",
    ))
    expected_message = (
        f"The image tag 'release' already exists in the '{repo}' repository and cannot be "
        f"overwritten because the tag is immutable."
    )
    assert (code, message) == ("ImageTagAlreadyExistsException", expected_message), (
        f"re-tagging an immutable tag answered {(code, message)!r}"
    )

    held = ecr.describe_images(repositoryName=repo, imageIds=[{"imageTag": "release"}])
    assert [d["imageDigest"] for d in held["imageDetails"]] == [first_digest], (
        f"after the refused push the tag points at {held['imageDetails']!r}, not the first manifest"
    )
    missing = ecr.batch_get_image(repositoryName=repo, imageIds=[{"imageDigest": second_digest}])
    assert missing["images"] == [] and [f["failureCode"] for f in missing["failures"]] == [
        "ImageNotFound"
    ], f"the refused manifest is readable or answered otherwise: {missing!r}"

    # The legal neighbour: the same manifest under a tag not yet taken is accepted.
    other = ecr.put_image(
        repositoryName=repo, imageManifest=second, imageManifestMediaType=_OCI_MANIFEST,
        imageTag="candidate",
    )["image"]
    assert other["imageId"] == {"imageDigest": second_digest, "imageTag": "candidate"}, (
        f"PutImage of the second manifest under a new tag answered {other['imageId']!r}"
    )
    read = ecr.batch_get_image(
        repositoryName=repo, imageIds=[{"imageTag": "candidate"}],
        acceptedMediaTypes=[_OCI_MANIFEST],
    )["images"]
    assert [i["imageManifest"] for i in read] == [second], (
        f"BatchGetImage by the new tag returned {[i.get('imageManifest') for i in read]!r}"
    )

    events = _await_events(ctx, ct, repo, start, 3)
    seen = sorted(
        (
            (e["requestParameters"].get("imageTag"), e.get("errorCode"), e.get("errorMessage"),
             e["eventSource"], e["readOnly"])
            for e in events
        ),
        key=lambda row: (row[0], row[1] or ""),
    )
    assert seen == [
        ("candidate", None, None, "ecr.amazonaws.com", False),
        ("release", None, None, "ecr.amazonaws.com", False),
        ("release", "ImageTagAlreadyExistsException", expected_message,
         "ecr.amazonaws.com", False),
    ], f"event history recorded the pushes as {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
