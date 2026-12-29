"""repository-name-led-by-a-digit-is-created-and-serves-registry-pulls."""
from __future__ import annotations

import hashlib
import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repository-name-led-by-a-digit-is-created-and-serves-registry-pulls"
GROUP = "naming"
SERVICES = ["ecr"]

_MANIFEST_TYPE = "application/vnd.docker.distribution.manifest.v2+json"


def _drop_repository(ecr, name):
    """Force-delete one repository; only RepositoryNotFoundException counts as already gone."""
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _blob(ecr, repo, data):
    """Store ``data`` as a blob through the layer-upload API; returns (digest, size)."""
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(data) - 1, layerPartBlob=data)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return digest, len(data)


def _settles(read, want, what, budget_s=60.0):
    """Poll ``read()`` until it equals ``want``; raise with the last answer when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {got!r} after {budget_s}s, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A repository name whose first character is a digit and which holds a period is accepted:
    the repository reads back under that name and its registry URI serves the pushed manifest.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_CreateRepository.html
    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/repository-create.html
    """
    ecr = ctx.client("ecr")
    name = "4" + ctx.unique_name("sim2real-ecr-digitlead-").lower() + ".v2"

    created = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]
    ctx.on_cleanup(lambda: _drop_repository(ecr, name))
    assert created["repositoryName"] == name, (
        f"CreateRepository answered repositoryName {created['repositoryName']!r}, sent {name!r}"
    )
    assert created["repositoryArn"].endswith(f":repository/{name}"), (
        f"the repository ARN does not end in repository/<name>: {created['repositoryArn']!r}"
    )

    found = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert [r["repositoryName"] for r in found] == [name], (
        f"DescribeRepositories by the digit-led name returned {[r['repositoryName'] for r in found]!r}"
    )
    assert found[0]["repositoryUri"] == created["repositoryUri"], (
        f"DescribeRepositories URI {found[0]['repositoryUri']!r} differs from the created one "
        f"{created['repositoryUri']!r}"
    )
    assert created["repositoryUri"].endswith("/" + name), (
        f"the repository URI does not end in /<name>: {created['repositoryUri']!r}"
    )

    layer_digest, layer_size = _blob(ecr, name, b"digit-led repository layer\n")
    config_digest, config_size = _blob(
        ecr, name, json.dumps({"architecture": "amd64", "os": "linux", "note": name}).encode()
    )
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": _MANIFEST_TYPE,
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": config_size, "digest": config_digest},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": layer_size, "digest": layer_digest}],
    })
    pushed = ecr.put_image(repositoryName=name, imageManifest=manifest, imageTag="first")
    manifest_digest = pushed["image"]["imageId"]["imageDigest"]
    assert manifest_digest == "sha256:" + hashlib.sha256(manifest.encode()).hexdigest(), (
        f"PutImage reported digest {manifest_digest!r}, not the sha256 of the manifest sent"
    )

    auth = ecr.get_authorization_token()["authorizationData"][0]
    assert not (p := ctx.published_url_mismatch(auth["proxyEndpoint"])), p
    registry = ctx.endpoint_url(auth["proxyEndpoint"]).rstrip("/")
    url = f"{registry}/v2/{name}/manifests/first"
    try:
        resp = requests.get(
            url,
            headers={"Authorization": f"Basic {auth['authorizationToken']}",
                     "Accept": _MANIFEST_TYPE},
            timeout=60, allow_redirects=False, verify=ctx.http_verify,
        )
    except (requests.ConnectionError, requests.Timeout) as exc:
        raise AssertionError(f"nothing answered GET {url}: {exc}") from exc
    assert resp.status_code == 200, (
        f"the registry manifest GET under the digit-led name answered {resp.status_code}: "
        f"{resp.content[:300]!r}"
    )
    assert resp.content == manifest.encode(), (
        f"the registry served a different manifest: {resp.content[:300]!r}"
    )
    _settles(lambda: ecr.list_images(repositoryName=name)["imageIds"],
             [{"imageDigest": manifest_digest, "imageTag": "first"}],
             "ListImages under the digit-led name")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
