"""registry-v2-manifest-delete-by-digest-removes-only-that-image."""
from __future__ import annotations

import hashlib
import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "registry-v2-manifest-delete-by-digest-removes-only-that-image"
GROUP = "registry-protocol"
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


def _call(ctx, method, url, token):
    """One registry request with the Basic token; returns (status, headers, body)."""
    try:
        resp = requests.request(
            method, url,
            headers={"Authorization": f"Basic {token}", "Accept": _MANIFEST_TYPE},
            timeout=60, allow_redirects=False, verify=ctx.http_verify,
        )
    except (requests.ConnectionError, requests.Timeout) as exc:
        raise AssertionError(f"nothing answered {method} {url}: {exc}") from exc
    return resp.status_code, resp.headers, resp.content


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


def _push(ecr, repo, label):
    """Push a one-layer image tagged ``label``; returns (manifest bytes, manifest digest)."""
    layer_digest, layer_size = _blob(ecr, repo, f"layer for {label}\n".encode())
    config_digest, config_size = _blob(
        ecr, repo, json.dumps({"architecture": "amd64", "os": "linux", "label": label}).encode()
    )
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": _MANIFEST_TYPE,
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": config_size, "digest": config_digest},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": layer_size, "digest": layer_digest}],
    })
    image = ecr.put_image(repositoryName=repo, imageManifest=manifest, imageTag=label)["image"]
    sent = "sha256:" + hashlib.sha256(manifest.encode()).hexdigest()
    got = image["imageId"]["imageDigest"]
    assert got == sent, f"PutImage for {label!r} returned the digest {got!r}, expected {sent!r}"
    return manifest.encode(), got


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A registry DELETE of a manifest by digest answers 202 and removes that image: its pull and
    a repeat DELETE answer 404 MANIFEST_UNKNOWN, while the other image in the repository stays.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/registry_auth.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-ecr-v2del-").lower()
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _drop_repository(ecr, repo))

    _, doomed = _push(ecr, repo, "doomed")
    kept_manifest, kept = _push(ecr, repo, "kept")
    assert doomed != kept, f"the two images share the digest {doomed!r}"

    auth = ecr.get_authorization_token()["authorizationData"][0]
    assert not (p := ctx.published_url_mismatch(auth["proxyEndpoint"])), p
    registry = ctx.endpoint_url(auth["proxyEndpoint"]).rstrip("/")
    token = auth["authorizationToken"]
    unknown = (404, b'{"errors":[{"code":"MANIFEST_UNKNOWN","message":"Requested image not found"}]}\n')

    status, _headers, body = _call(ctx, "DELETE", f"{registry}/v2/{repo}/manifests/{doomed}", token)
    assert (status, body) == (202, b""), (
        f"DELETE of the manifest by digest answered {status!r} {body[:300]!r}, expected 202 and no body"
    )

    _settles(lambda: _call(ctx, "GET", f"{registry}/v2/{repo}/manifests/{doomed}", token)[::2],
             unknown, "a pull of the deleted digest")
    status, _headers, body = _call(ctx, "DELETE", f"{registry}/v2/{repo}/manifests/{doomed}", token)
    assert (status, body) == unknown, (
        f"a repeat DELETE of the digest answered {status!r} {body[:300]!r}, expected {unknown!r}"
    )

    def _describe_deleted():
        try:
            return ecr.describe_images(repositoryName=repo, imageIds=[{"imageDigest": doomed}])
        except ClientError as exc:
            return (exc.response["Error"]["Code"], exc.response["Error"]["Message"])

    expected = ("ImageNotFoundException",
                f"The image with imageId {{imageDigest:'{doomed}', imageTag:'null'}} does not "
                f"exist within the repository with name '{repo}' in the registry with id "
                f"'{ctx.account}'")
    _settles(_describe_deleted, expected, "DescribeImages for the deleted digest")

    def _listed():
        seen = set()
        for page in ecr.get_paginator("list_images").paginate(repositoryName=repo):
            seen.update((i.get("imageDigest"), i.get("imageTag")) for i in page["imageIds"])
        return seen

    _settles(_listed, {(kept, "kept")}, "ListImages after the registry delete")
    status, _headers, body = _call(ctx, "GET", f"{registry}/v2/{repo}/manifests/kept", token)
    assert (status, body) == (200, kept_manifest), (
        f"the kept image no longer pulls: {status!r} {body[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
