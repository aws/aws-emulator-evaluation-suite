"""ecr-docker-registry-api-round-trip."""
from __future__ import annotations

import hashlib
import json
import os
from urllib.parse import urljoin

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecr-docker-registry-api-round-trip"
GROUP = "state-machine"
SERVICES = ["ecr"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An image pushed over the registry v2 API is listed by ECR under its digest and its
    manifest GET hashes to it; after BatchDeleteImage the digest is refused
    ImageNotFoundException with the exact message and the manifest GET is 404 MANIFEST_UNKNOWN."""
    ecr = ctx.client("ecr")
    repo_name = ctx.unique_name("sim2real-ecr-dockerapi-")
    ecr.create_repository(
        repositoryName=repo_name, tags=[{"Key": "sim2real", "Value": "ecr-dockerapi"}]
    )
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=repo_name, force=True))

    auth = ecr.get_authorization_token()["authorizationData"][0]
    proxy_endpoint = auth["proxyEndpoint"]
    token = auth["authorizationToken"]  # already base64("AWS:<password>") for Basic auth

    # The registry host is the one the target published; ctx.endpoint_url keeps it on the target.
    registry = ctx.endpoint_url(proxy_endpoint).rstrip("/")
    url = f"{registry}/v2/{repo_name}/manifests/v1"
    auth_headers = {
        "Authorization": f"Basic {token}",
        "Accept": "application/vnd.docker.distribution.manifest.v2+json",
    }

    image_digest = _push_minimal_image(ctx, registry, repo_name, "v1", auth_headers)

    described = ecr.describe_images(repositoryName=repo_name, imageIds=[{"imageTag": "v1"}])["imageDetails"]
    api_digests = [d.get("imageDigest") for d in described]
    assert api_digests == [image_digest], (
        f"DescribeImages(imageTag=v1) after the registry push reported {api_digests!r}, expected "
        f"[{image_digest!r}]; the AWS API and the registry endpoint disagree about the same object"
    )

    status, _, body = _registry(ctx, "GET", url, auth_headers)
    assert status == 200, f"Docker Registry v2 manifest GET returned {status!r}, expected 200: {body[:300]!r}"
    recomputed_digest = f"sha256:{_sha256_hex(body)}"
    assert recomputed_digest == image_digest, (
        f"the manifest bytes served by GET hash to {recomputed_digest!r}, but the push and the API "
        f"reported imageDigest {image_digest!r} for the same tag; the AWS API and the registry "
        f"endpoint disagree about the identity of the same object"
    )

    # Real ECR omits Docker-Content-Digest on GET and emits it only on HEAD, so the header is
    # asserted where the service actually serves it.
    head_status, head_headers, head_body = _registry(ctx, "HEAD", url, auth_headers)
    assert head_status == 200, (
        f"Docker Registry v2 manifest HEAD returned {head_status!r}, expected 200: {head_body[:300]!r}"
    )
    head_content_digest = head_headers.get("Docker-Content-Digest")
    assert head_content_digest == image_digest, (
        f"HEAD reported Docker-Content-Digest {head_content_digest!r}, but PutImage reported "
        f"imageDigest {image_digest!r} for the same tag; a client that trusts the header would "
        f"pin the wrong content"
    )

    manifest = json.loads(body)
    assert manifest["schemaVersion"] == 2, (
        f"served manifest schemaVersion {manifest.get('schemaVersion')!r}, expected 2"
    )
    assert manifest["config"]["mediaType"] == "application/vnd.docker.container.image.v1+json", (
        f"served manifest config mediaType {manifest['config'].get('mediaType')!r}, expected "
        f"'application/vnd.docker.container.image.v1+json'"
    )

    # Delete the image, then prove it gone over the API and over the registry protocol.
    deleted = ecr.batch_delete_image(repositoryName=repo_name, imageIds=[{"imageDigest": image_digest}])
    assert deleted["failures"] == [], f"BatchDeleteImage of the pushed image reported failures {deleted['failures']!r}"
    assert [i.get("imageDigest") for i in deleted["imageIds"]] == [image_digest], (
        f"BatchDeleteImage deleted {deleted['imageIds']!r}, expected exactly the pushed digest"
    )

    # Gone beat 1: a read by digest is refused with the specific not-found code.
    code, http, message = _error(
        lambda: ecr.describe_images(repositoryName=repo_name, imageIds=[{"imageDigest": image_digest}])
    )
    assert code == "ImageNotFoundException", f"expected ImageNotFoundException for the deleted digest, got {code}"
    assert http == 400, f"expected HTTP 400 for the deleted digest, got {http}"
    expected_message = f"The image with imageId {{imageDigest:'{image_digest}', imageTag:'null'}} does not exist within the repository with name '{repo_name}' in the registry with id '{ctx.account}'"
    assert message == expected_message, f"expected the message {expected_message!r}, got {message!r}"

    # Gone beat 2: the repository listing no longer holds the digest or the tag.
    listed = [
        i
        for page in ecr.get_paginator("list_images").paginate(repositoryName=repo_name)
        for i in page["imageIds"]
    ]
    assert not [i for i in listed if i.get("imageDigest") == image_digest or i.get("imageTag") == "v1"], (
        f"ListImages still lists the deleted image: {listed!r}"
    )

    # The registry protocol agrees: the tag no longer resolves to a manifest.
    gone_status, _, gone_body = _registry(ctx, "GET", url, auth_headers)
    assert gone_status == 404, f"manifest GET of the deleted tag returned HTTP {gone_status}, expected 404"
    codes = [e.get("code") for e in json.loads(gone_body or b"{}").get("errors") or []]
    assert "MANIFEST_UNKNOWN" in codes, f"expected registry error code MANIFEST_UNKNOWN, got {gone_body[:300]!r}"

    # Gone beat 3: a second delete of the dead digest reports it not found in its structured imageId.
    again = ecr.batch_delete_image(repositoryName=repo_name, imageIds=[{"imageDigest": image_digest}])
    assert again["imageIds"] == [], f"re-delete of the dead digest reported deleting {again['imageIds']!r}"
    assert len(again["failures"]) == 1, f"expected one failure on re-delete, got {again['failures']!r}"
    failure = again["failures"][0]
    assert failure["failureCode"] == "ImageNotFound", f"expected failureCode ImageNotFound, got {failure!r}"
    assert failure["imageId"].get("imageDigest") == image_digest, (
        f"the re-delete failure does not name the deleted digest: {failure!r}"
    )


def _registry(ctx, method: str, url: str, headers: dict, data: bytes | None = None) -> tuple[int, dict, bytes]:
    """One Docker Registry v2 request to the target's registry; returns (status, headers, body)."""
    try:
        resp = requests.request(method, url, headers=headers, data=data, timeout=30, verify=ctx.http_verify)
    except (requests.ConnectionError, requests.Timeout) as exc:
        raise AssertionError(
            f"DATAPLANE_UNIMPLEMENTED: nothing answered the Docker Registry v2 {method} at {url}: {exc}"
        ) from exc
    return resp.status_code, resp.headers, resp.content


def _error(fn):
    """Call fn(); return its ClientError (code, HTTP status, message). An unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response.get("Error", {}).get("Code"),
            exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode"),
            exc.response.get("Error", {}).get("Message") or "",
        )
    raise AssertionError(f"expected a ClientError, but the call SUCCEEDED and returned {result!r}")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _location(ctx, registry: str, headers: dict, what: str) -> str:
    """The upload URL a registry answered with: a relative Location resolves against the
    registry, an absolute one is kept on the target."""
    location = headers.get("Location")
    assert location, f"{what}: the registry answered without a Location header"
    if location.startswith(("http://", "https://")):
        return ctx.endpoint_url(location)
    return urljoin(f"{registry}/", location)


def _upload_blob(ctx, registry: str, repo_name: str, data: bytes, auth_headers: dict) -> str:
    """Docker push's blob upload: POST starts a session, PATCH sends the bytes, PUT ?digest commits."""
    digest = f"sha256:{_sha256_hex(data)}"
    auth = {"Authorization": auth_headers["Authorization"]}
    status, headers, body = _registry(ctx, "POST", f"{registry}/v2/{repo_name}/blobs/uploads/", auth)
    assert status == 202, f"blob upload POST returned {status!r}, expected 202: {body[:300]!r}"
    upload_url = _location(ctx, registry, headers, "blob upload POST")
    status, headers, body = _registry(
        ctx, "PATCH", upload_url, {**auth, "Content-Type": "application/octet-stream"}, data
    )
    # The OCI distribution spec answers a chunk PATCH with 202; ECR answers 201. Both carry Location.
    assert status in (201, 202), f"blob upload PATCH returned {status!r}, expected 201 or 202: {body[:300]!r}"
    upload_url = _location(ctx, registry, headers, "blob upload PATCH")
    sep = "&" if "?" in upload_url else "?"
    status, headers, body = _registry(ctx, "PUT", f"{upload_url}{sep}digest={digest}", auth)
    assert status == 201, f"blob upload PUT ?digest returned {status!r}, expected 201: {body[:300]!r}"
    return digest


def _push_minimal_image(ctx, registry: str, repo_name: str, tag: str, auth_headers: dict) -> str:
    layer_bytes = b"sim2real-ecr-layer-" + os.urandom(16)
    layer_digest = _upload_blob(ctx, registry, repo_name, layer_bytes, auth_headers)

    config = {
        "architecture": "amd64",
        "os": "linux",
        "config": {},
        "rootfs": {"type": "layers", "diff_ids": [layer_digest]},
        "history": [{"created": "2024-01-01T00:00:00Z", "created_by": "sim2real"}],
    }
    config_bytes = json.dumps(config).encode("utf-8")
    config_digest = _upload_blob(ctx, registry, repo_name, config_bytes, auth_headers)

    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {
            "mediaType": "application/vnd.docker.container.image.v1+json",
            "size": len(config_bytes),
            "digest": config_digest,
        },
        "layers": [
            {
                "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                "size": len(layer_bytes),
                "digest": layer_digest,
            }
        ],
    }
    manifest_bytes = json.dumps(manifest).encode("utf-8")
    status, _, body = _registry(
        ctx,
        "PUT",
        f"{registry}/v2/{repo_name}/manifests/{tag}",
        {"Authorization": auth_headers["Authorization"], "Content-Type": manifest["mediaType"]},
        manifest_bytes,
    )
    assert status == 201, f"manifest PUT returned {status!r}, expected 201: {body[:300]!r}"
    return f"sha256:{_sha256_hex(manifest_bytes)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
