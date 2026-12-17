"""put-image-over-an-immutable-tag-rejected-and-audited-with-its-error-code."""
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

CHECK = "put-image-over-an-immutable-tag-rejected-and-audited-with-its-error-code"
GROUP = "eventing"
SERVICES = ["cloudtrail", "ecr"]

_MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
_CONFIG_TYPE = "application/vnd.oci.image.config.v1+json"
_LAYER_TYPE = "application/vnd.oci.image.layer.v1.tar+gzip"
# Management events reach LookupEvents minutes after the call.
_LOOKUP_BUDGET_S = 900.0
_MAX_PAGES = 30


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected PutImage to be refused, but it returned {result!r}")


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _push_blob(ecr, repo: str, blob: bytes) -> str:
    digest = _digest(blob)
    upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload_id, partFirstByte=0,
        partLastByte=len(blob) - 1, layerPartBlob=blob,
    )
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload_id, layerDigests=[digest])
    return digest


def _build_manifest(ecr, repo: str, variant: str) -> str:
    """An OCI image of one check-written file whose content, and so digest, follows ``variant``."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        content = f"variant {variant}\n".encode()
        member = tarfile.TarInfo(f"payload/{variant}.txt")
        member.size = len(content)
        member.mtime = 0
        tar.addfile(member, io.BytesIO(content))
    tar_bytes = buf.getvalue()
    layer = gzip.compress(tar_bytes, mtime=0)
    config = json.dumps(
        {"architecture": "amd64", "os": "linux",
         "rootfs": {"type": "layers", "diff_ids": [_digest(tar_bytes)]}},
        sort_keys=True,
    ).encode()
    return json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": _MANIFEST_TYPE,
            "config": {"mediaType": _CONFIG_TYPE, "size": len(config),
                       "digest": _push_blob(ecr, repo, config)},
            "layers": [{"mediaType": _LAYER_TYPE, "size": len(layer),
                        "digest": _push_blob(ecr, repo, layer)}],
        },
        sort_keys=True,
    )


def _lookup_put_images(ct, since) -> list[dict]:
    out: list[dict] = []
    req = {
        "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": "PutImage"}],
        "StartTime": since,
    }
    for _ in range(_MAX_PAGES):
        resp = ct.lookup_events(**req)
        out.extend(json.loads(e["CloudTrailEvent"]) for e in resp["Events"])
        if not resp.get("NextToken"):
            return out
        req["NextToken"] = resp["NextToken"]
    raise AssertionError(f"LookupEvents for PutImage kept paging past {_MAX_PAGES} pages")


def _await_audit(ctx, ct, since, repo: str, want: int) -> list[dict]:
    """Poll until ``want`` PutImage records name ``repo``; returns them."""
    left = ctx.time_left()
    budget = _LOOKUP_BUDGET_S if left is None else min(_LOOKUP_BUDGET_S, left - 90.0)
    deadline = time.monotonic() + budget
    while True:
        mine = [r for r in _lookup_put_images(ct, since)
                if (r.get("requestParameters") or {}).get("repositoryName") == repo]
        if len(mine) >= want:
            return mine
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{len(mine)} of {want} PutImage records for the repository arrived in "
                f"{budget:.0f}s"
            )
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:eventing", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """On an IMMUTABLE repository a second push to a taken tag is refused, the tag keeps its first
    image, and CloudTrail audits the refused PutImage with its errorCode and no image response.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-tag-mutability.html
    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/logging-using-cloudtrail.html
    """
    ecr = ctx.client("ecr")
    ct = ctx.client("cloudtrail")
    repo = ctx.unique_name("sim2real-xsvc-immut-")
    tag = "stable"
    spare_tag = "stable-next"

    ecr.create_repository(
        repositoryName=repo, imageTagMutability="IMMUTABLE",
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=repo, force=True),
        "RepositoryNotFoundException",
    ))

    first = _build_manifest(ecr, repo, "first")
    second = _build_manifest(ecr, repo, "second")
    first_digest, second_digest = _digest(first.encode()), _digest(second.encode())
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    ecr.put_image(repositoryName=repo, imageManifest=first,
                  imageManifestMediaType=_MANIFEST_TYPE, imageTag=tag)

    got = _refusal(lambda: ecr.put_image(
        repositoryName=repo, imageManifest=second,
        imageManifestMediaType=_MANIFEST_TYPE, imageTag=tag,
    ))
    assert got == (
        "ImageTagAlreadyExistsException",
        f"The image tag '{tag}' already exists in the '{repo}' repository and cannot be "
        "overwritten because the tag is immutable.",
    ), f"pushing a second image to an immutable tag gave {got!r}"

    served = ecr.batch_get_image(repositoryName=repo, imageIds=[{"imageTag": tag}])
    assert [i["imageId"]["imageDigest"] for i in served["images"]] == [first_digest], (
        f"after the refusal the tag serves {served['images']!r}, expected only the first image"
    )
    missing = ecr.batch_get_image(repositoryName=repo, imageIds=[{"imageDigest": second_digest}])
    assert missing["images"] == [], "the refused manifest was stored anyway"

    # The legal neighbour: the same manifest under a tag nobody holds is accepted.
    spare = ecr.put_image(repositoryName=repo, imageManifest=second,
                          imageManifestMediaType=_MANIFEST_TYPE, imageTag=spare_tag)["image"]
    assert spare["imageId"] == {"imageDigest": second_digest, "imageTag": spare_tag}, (
        f"the push to a free tag returned {spare['imageId']!r}"
    )

    records = _await_audit(ctx, ct, since, repo, 3)
    by_tag: dict[str, list[dict]] = {}
    for rec in records:
        by_tag.setdefault(rec["requestParameters"].get("imageTag"), []).append(rec)
    assert sorted(len(v) for v in by_tag.values()) == [1, 2] and len(by_tag[tag]) == 2, (
        f"audited PutImage tags were {sorted((k, len(v)) for k, v in by_tag.items())!r}, "
        f"expected two for {tag!r} and one for {spare_tag!r}"
    )
    refused = [r for r in by_tag[tag] if "errorCode" in r]
    accepted = [r for r in by_tag[tag] if "errorCode" not in r]
    assert len(refused) == 1 and len(accepted) == 1, (
        f"the two pushes to {tag!r} were audited with errorCodes "
        f"{[r.get('errorCode') for r in by_tag[tag]]!r}, expected one refusal and one success"
    )
    bad = refused[0]
    assert bad["errorCode"] == "ImageTagAlreadyExistsException", (
        f"the refused push was audited with errorCode {bad['errorCode']!r}"
    )
    assert bad.get("responseElements") is None, (
        f"the refused push was audited with responseElements {bad.get('responseElements')!r}"
    )
    good_image = accepted[0]["responseElements"]["image"]["imageId"]
    assert good_image == {"imageDigest": first_digest, "imageTag": tag}, (
        f"the accepted push was audited with imageId {good_image!r}"
    )
    spare_image = by_tag[spare_tag][0]["responseElements"]["image"]["imageId"]
    assert spare_image == {"imageDigest": second_digest, "imageTag": spare_tag}, (
        f"the push to the free tag was audited with imageId {spare_image!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
