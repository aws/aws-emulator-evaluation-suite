"""put-image-manifest-of-exactly-4-mib-accepted-and-one-character-more-rejected."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import tarfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-image-manifest-of-exactly-4-mib-accepted-and-one-character-more-rejected"
GROUP = "manifest-length-bound"
SERVICES = ["ecr"]

_MAX_MANIFEST = 4194304
_PAD_KEY = "org.example.padding"
_UPLOAD_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {str(result)[:300]!r}")


def _push_blob(ecr, repo: str, data: bytes) -> str:
    """Upload ``data`` as one layer part and return its digest, checking each id where it is returned."""
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    assert isinstance(upload, str) and _UPLOAD_ID.fullmatch(upload), (
        f"InitiateLayerUpload returned an uploadId of type {type(upload).__name__} and length "
        f"{len(upload) if isinstance(upload, str) else 0}, not a lowercase UUID"
    )
    part = ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload, partFirstByte=0,
        partLastByte=len(data) - 1, layerPartBlob=data,
    )
    assert part["uploadId"] == upload, "UploadLayerPart answered for a different uploadId"
    assert part["lastByteReceived"] == len(data) - 1, (
        f"UploadLayerPart reported last byte {part['lastByteReceived']}, not {len(data) - 1}"
    )
    done = ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    assert done["layerDigest"] == digest, (
        f"CompleteLayerUpload stored the layer as {done['layerDigest']!r}, not its sha256 {digest!r}"
    )
    return digest


def _layer_tarball() -> bytes:
    """A gzipped tar holding one small text file, byte-stable across runs."""
    body = b"manifest length bound probe\n"
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        info = tarfile.TarInfo("probe.txt")
        info.size = len(body)
        info.mtime = 0
        tar.addfile(info, io.BytesIO(body))
    return gzip.compress(raw.getvalue(), mtime=0)


def _manifest(config: tuple[str, int], layer: tuple[str, int], length: int) -> str:
    """An OCI image manifest padded through one annotation to exactly ``length`` characters."""
    doc = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                   "digest": config[0], "size": config[1]},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": layer[0], "size": layer[1]}],
        "annotations": {_PAD_KEY: ""},
    }
    bare = len(json.dumps(doc, separators=(",", ":")))
    doc["annotations"][_PAD_KEY] = "p" * (length - bare)
    text = json.dumps(doc, separators=(",", ":"))
    assert len(text) == length, f"built a manifest of {len(text)} characters, wanted {length}"
    return text


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """PutImage stores a manifest of exactly 4194304 characters and serves it back byte for byte,
    and refuses a manifest one character longer without storing an image under its tag.
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-behav-ecr-mlen-")
    ecr.create_repository(repositoryName=repo)
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=repo, force=True),
        "RepositoryNotFoundException",
    ))

    config_bytes = json.dumps(
        {"architecture": "amd64", "os": "linux",
         "rootfs": {"type": "layers", "diff_ids": []}, "config": {}},
        separators=(",", ":"),
    ).encode()
    layer_bytes = _layer_tarball()
    config = (_push_blob(ecr, repo, config_bytes), len(config_bytes))
    layer = (_push_blob(ecr, repo, layer_bytes), len(layer_bytes))

    at_limit = _manifest(config, layer, _MAX_MANIFEST)
    pushed = ecr.put_image(repositoryName=repo, imageManifest=at_limit, imageTag="at-limit")
    want_digest = "sha256:" + hashlib.sha256(at_limit.encode()).hexdigest()
    got_digest = pushed["image"]["imageId"]["imageDigest"]
    assert got_digest == want_digest, (
        f"a manifest at the limit was stored under digest {got_digest!r}, not its sha256 {want_digest!r}"
    )

    fetched = ecr.batch_get_image(
        repositoryName=repo, imageIds=[{"imageTag": "at-limit"}],
        acceptedMediaTypes=["application/vnd.oci.image.manifest.v1+json"],
    )
    assert fetched["failures"] == [], f"reading the at-limit image failed: {fetched['failures']!r}"
    served = fetched["images"][0]["imageManifest"]
    assert served == at_limit, (
        f"the stored manifest came back as {len(served)} characters that differ from the "
        f"{len(at_limit)} pushed"
    )

    over = _manifest(config, layer, _MAX_MANIFEST + 1)
    code, message = _refusal(
        lambda: ecr.put_image(repositoryName=repo, imageManifest=over, imageTag="over-limit")
    )
    assert code == "InvalidParameterException", f"a manifest one over the limit gave {code!r}: {message!r}"
    assert message == (
        "Invalid parameter at 'imageManifest' failed to satisfy constraint: "
        f"'Member must have length less than or equal to {_MAX_MANIFEST}'"
    ), f"the over-limit refusal said {message!r}"

    listed = ecr.list_images(repositoryName=repo, filter={"tagStatus": "TAGGED"})["imageIds"]
    tags_seen = sorted(i.get("imageTag", "") for i in listed)
    assert tags_seen == ["at-limit"], f"after the refusal the repository holds tags {tags_seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
