"""basic-scan-result-is-read-from-scan-findings-not-describe-images."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "basic-scan-result-is-read-from-scan-findings-not-describe-images"
GROUP = "image-scanning"
SERVICES = ["ecr"]

_OS_RELEASE = (
    b'NAME="Amazon Linux"\nVERSION="2023"\nID="amzn"\nID_LIKE="fedora"\n'
    b'VERSION_ID="2023"\nPLATFORM_ID="platform:al2023"\nPRETTY_NAME="Amazon Linux 2023"\n'
)


def _drop_repository(ecr, name):
    def undo():
        try:
            ecr.delete_repository(repositoryName=name, force=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
                raise

    return undo


def _upload(ecr, repo, data):
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(data) - 1, layerPartBlob=data)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return digest


def _push(ecr, repo, tag, marker):
    """Push a single-layer image carrying an os-release file and a marker; return its digest."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for path, body in (("etc/os-release", _OS_RELEASE), ("srv/marker", marker.encode())):
            info = tarfile.TarInfo(path)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    plain = buf.getvalue()
    layer = gzip.compress(plain, mtime=0)
    config = json.dumps({"architecture": "amd64", "os": "linux", "config": {},
                         "rootfs": {"type": "layers",
                                    "diff_ids": ["sha256:" + hashlib.sha256(plain).hexdigest()]}}
                        ).encode()
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(config), "digest": _upload(ecr, repo, config)},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(layer), "digest": _upload(ecr, repo, layer)}],
    })
    out = ecr.put_image(repositoryName=repo, imageManifest=manifest, imageTag=tag)
    return out["image"]["imageId"]["imageDigest"]


def _scan_settles(ecr, repo, digest, budget_s=300.0):
    """Poll DescribeImageScanFindings until the scan leaves PENDING / IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        got = ecr.describe_image_scan_findings(repositoryName=repo, imageId={"imageDigest": digest})
        if got["imageScanStatus"]["status"] not in ("PENDING", "IN_PROGRESS"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"the scan had not settled after {budget_s}s: {got['imageScanStatus']!r}")
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A basic scan's outcome is served by DescribeImageScanFindings for the scanned digest, while
    DescribeImages for that same image carries neither imageScanStatus nor imageScanFindingsSummary.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-scanning.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-scanread-")
    ecr.create_repository(
        repositoryName=repo,
        imageScanningConfiguration={"scanOnPush": False},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_repository(ecr, repo))

    digest = _push(ecr, repo, "scan-me", ctx.unique_name("m-"))
    started = ecr.start_image_scan(repositoryName=repo, imageId={"imageDigest": digest})
    assert started["imageId"]["imageDigest"] == digest, (
        f"StartImageScan answered for another image: {started['imageId']!r}"
    )

    result = _scan_settles(ecr, repo, digest)
    status = result["imageScanStatus"]["status"]
    assert status == "COMPLETE", f"the basic scan ended {result['imageScanStatus']!r}"
    assert (result["repositoryName"], result["imageId"]["imageDigest"]) == (repo, digest), (
        f"the findings answer names {result['repositoryName']!r} / {result['imageId']!r}"
    )
    findings = result["imageScanFindings"]
    assert findings["findings"] == [] and findings["findingSeverityCounts"] == {}, (
        f"an image with no packages reported findings: {findings!r}"
    )
    assert "imageScanCompletedAt" in findings, f"a COMPLETE scan lacks imageScanCompletedAt: {findings!r}"

    details = ecr.describe_images(repositoryName=repo, imageIds=[{"imageDigest": digest}])["imageDetails"]
    assert [d["imageDigest"] for d in details] == [digest], f"DescribeImages returned {details!r}"
    carried = sorted(k for k in ("imageScanStatus", "imageScanFindingsSummary") if k in details[0])
    assert carried == [], f"DescribeImages carried scan attributes {carried!r}: {details[0]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
