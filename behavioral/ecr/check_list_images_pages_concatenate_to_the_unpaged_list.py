"""list-images-pages-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import hashlib
import json
import time

from behavioral_harness import tags

CHECK = "list-images-pages-concatenate-to-the-unpaged-list"
GROUP = "pagination"
SERVICES = ["ecr"]

_MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
_PAGE = 2


def _digest_of(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _upload(ecr, repo: str, blob: bytes) -> str:
    """Single-part blob upload; returns its digest."""
    digest = _digest_of(blob)
    uid = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=uid, partFirstByte=0,
                          partLastByte=len(blob) - 1, layerPartBlob=blob)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=uid, layerDigests=[digest])
    return digest


def _manifest(ecr, repo: str, layer: tuple[str, int], variant: str) -> str:
    """An OCI manifest over the shared layer whose config differs by ``variant``."""
    config = json.dumps({"architecture": "arm64", "os": "linux", "variant": variant,
                         "rootfs": {"type": "layers", "diff_ids": []}}, sort_keys=True).encode()
    cfg = _upload(ecr, repo, config)
    return json.dumps({
        "schemaVersion": 2,
        "mediaType": _MANIFEST_TYPE,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                   "digest": cfg, "size": len(config)},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": layer[0], "size": layer[1]}],
    })


def _entries(ids: list) -> list:
    return [(i["imageDigest"], i.get("imageTag")) for i in ids]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListImages walked two entries at a time yields every pushed digest-and-tag pair exactly once,
    and the walk's concatenation equals the list one unpaged call returns.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ListImages.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-lspage-").lower()
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda r=repo: ecr.delete_repository(repositoryName=r, force=True))

    layer_blob = b"uncompressed layer bytes for the paging image\n" * 4
    layer = (_upload(ecr, repo, layer_blob), len(layer_blob))
    expected = set()
    for variant, image_tags in (("first", ["alpha", "beta", "gamma"]), ("second", ["delta", "epsilon"])):
        body = _manifest(ecr, repo, layer, variant)
        digest = _digest_of(body.encode())
        for t in image_tags:
            put = ecr.put_image(repositoryName=repo, imageManifest=body, imageTag=t)
            assert put["image"]["imageId"]["imageDigest"] == digest, (
                f"tag {t!r} landed on {put['image']['imageId']['imageDigest']!r}, expected {digest!r}"
            )
            expected.add((digest, t))
    assert len({d for d, _ in expected}) == 2, f"expected two distinct digests, got {expected!r}"

    deadline = time.monotonic() + 60
    while True:
        whole = ecr.list_images(repositoryName=repo)
        unpaged = _entries(whole["imageIds"])
        if set(unpaged) == expected or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert set(unpaged) == expected and len(unpaged) == len(expected), (
        f"unpaged ListImages returned {sorted(unpaged)!r}, expected {sorted(expected)!r}"
    )
    assert whole.get("nextToken") is None, "an unpaged list of five images still issued a nextToken"

    walked, pages, token = [], [], None
    for _ in range(10):
        kwargs = {"repositoryName": repo, "maxResults": _PAGE}
        if token:
            kwargs["nextToken"] = token
        page = ecr.list_images(**kwargs)
        pages.append(len(page["imageIds"]))
        walked.extend(_entries(page["imageIds"]))
        token = page.get("nextToken")
        if not token:
            break
    assert token is None, f"the walk was still issuing tokens after {len(pages)} pages"
    assert all(n <= _PAGE for n in pages), f"page sizes {pages!r} exceed maxResults={_PAGE}"
    assert len(pages) >= 3, f"five entries at {_PAGE} per page came back in {len(pages)} page(s): {pages!r}"
    assert len(walked) == len(set(walked)), f"the paged walk repeated an entry: {walked!r}"
    assert sorted(walked) == sorted(unpaged), (
        f"paged walk {sorted(walked)!r} differs from the unpaged list {sorted(unpaged)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
