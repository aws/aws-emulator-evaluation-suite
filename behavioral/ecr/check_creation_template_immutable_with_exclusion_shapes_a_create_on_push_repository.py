"""creation-template-immutable-with-exclusion-shapes-a-create-on-push-repository."""
from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.parse

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "creation-template-immutable-with-exclusion-shapes-a-create-on-push-repository"
GROUP = "repository-creation-template"
SERVICES = ["ecr"]

_FILTERS = [{"filterType": "WILDCARD", "filter": "snap-*"}]
_UPLOAD_ID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _push_blob(ecr, repo: str, data: bytes) -> dict:
    """One-part layer upload through the API; returns the blob's size and digest."""
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    assert isinstance(upload, str) and _UPLOAD_ID.fullmatch(upload), (
        f"InitiateLayerUpload answered an uploadId that is not a UUID: {type(upload).__name__} "
        f"of length {len(upload) if isinstance(upload, str) else 'n/a'}"
    )
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(data) - 1, layerPartBlob=data)
    digest = _sha(data)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return {"size": len(data), "digest": digest}


def _manifest(push, marker: str) -> str:
    """Upload one layer and its config through ``push`` (bytes to size and digest); return the manifest."""
    layer = push(f"{marker}\n".encode())
    config = push(json.dumps(
        {"architecture": "amd64", "os": "linux",
         "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]}}).encode())
    return json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json", **config},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", **layer}],
    })


def _registry_call(ctx, method: str, url: str, token: str, *, body=None, extra=None):
    """One registry v2 request with the Basic token; a redirect is returned, not followed."""
    headers = {"Authorization": f"Basic {token}", **(extra or {})}
    try:
        return requests.request(method, url, headers=headers, data=body, timeout=60,
                                allow_redirects=False, verify=ctx.http_verify)
    except (requests.ConnectionError, requests.Timeout) as exc:
        raise AssertionError(f"the registry did not answer {method} {url}: {exc}") from exc


def _registry_blob(ctx, registry: str, token: str, repo: str, data: bytes) -> dict:
    """POST an upload session, then PUT the whole blob into it with its digest.

    A new template reaches the registry eventually, so a first push may be refused NAME_UNKNOWN until then."""
    deadline = time.monotonic() + 60
    while True:
        opened = _registry_call(ctx, "POST", f"{registry}/v2/{repo}/blobs/uploads/", token)
        if opened.status_code != 404 or "NAME_UNKNOWN" not in opened.text or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert opened.status_code == 202, (
        f"opening an upload to {repo!r} answered {opened.status_code}: {opened.text[:300]!r}"
    )
    location = opened.headers.get("Location", "")
    if urllib.parse.urlsplit(location).scheme:
        session = ctx.endpoint_url(location)
    else:
        session = urllib.parse.urljoin(registry + "/", location)
    where = urllib.parse.urlsplit(session)
    assert where.netloc == urllib.parse.urlsplit(registry).netloc, (
        f"the upload session Location names host {where.netloc!r}, not the registry host"
    )
    assert where.path.startswith(f"/v2/{repo}/blobs/uploads/") and len(where.path) > len(
        f"/v2/{repo}/blobs/uploads/"
    ), f"the upload session Location has path {where.path!r}, expected /v2/{repo}/blobs/uploads/<session>"
    digest = _sha(data)
    joiner = "&" if "?" in session else "?"
    done = _registry_call(ctx, "PUT", f"{session}{joiner}digest={digest}", token, body=data,
                          extra={"Content-Type": "application/octet-stream"})
    assert done.status_code == 201, (
        f"completing the blob upload answered {done.status_code}: {done.text[:300]!r}"
    )
    return {"size": len(data), "digest": digest}


def _drop_repo(ecr, name: str) -> None:
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _drop_template(ecr, prefix: str) -> None:
    try:
        ecr.delete_repository_creation_template(prefix=prefix)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TemplateNotFoundException":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "concern:representation",
      "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A repository created by a first registry push under a CREATE_ON_PUSH template inherits its
    IMMUTABLE_WITH_EXCLUSION tag mutability and exclusion filter: a tag matching the filter moves,
    and any other tag is refused ImageTagAlreadyExistsException.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/repository-creation-templates.html
    """
    ecr = ctx.client("ecr")
    prefix = ctx.unique_name("sim2real-ecr-tpl-").lower()
    made = ecr.create_repository_creation_template(
        prefix=prefix, appliedFor=["CREATE_ON_PUSH"],
        description="sim2real create-on-push template",
        imageTagMutability="IMMUTABLE_WITH_EXCLUSION",
        imageTagMutabilityExclusionFilters=_FILTERS,
    )
    ctx.on_cleanup(lambda: _drop_template(ecr, prefix))
    echoed = made["repositoryCreationTemplate"]
    assert (echoed["imageTagMutability"], echoed["imageTagMutabilityExclusionFilters"]) == (
        "IMMUTABLE_WITH_EXCLUSION", _FILTERS
    ), f"the template was created as {echoed!r}"

    repo = f"{prefix}/app"
    ctx.on_cleanup(lambda: _drop_repo(ecr, repo))
    auth = ecr.get_authorization_token()["authorizationData"][0]
    registry = ctx.endpoint_url(auth["proxyEndpoint"]).rstrip("/")
    token = auth["authorizationToken"]
    first = _manifest(lambda data: _registry_blob(ctx, registry, token, repo, data),
                      f"first image for {repo}")
    put = _registry_call(ctx, "PUT", f"{registry}/v2/{repo}/manifests/v1", token,
                         body=first.encode(),
                         extra={"Content-Type": "application/vnd.docker.distribution.manifest.v2+json"})
    assert put.status_code == 201, f"pushing manifest v1 answered {put.status_code}: {put.text[:300]!r}"
    assert put.headers.get("Docker-Content-Digest") == _sha(first.encode()), (
        f"the pushed manifest's digest header is {put.headers.get('Docker-Content-Digest')!r}"
    )
    ecr.put_image(repositoryName=repo, imageManifest=first, imageTag="snap-1")

    described = ecr.describe_repositories(repositoryNames=[repo])["repositories"]
    assert len(described) == 1, f"the pushed-to name described {described!r}"
    shape = (described[0]["imageTagMutability"],
             described[0].get("imageTagMutabilityExclusionFilters"))
    assert shape == ("IMMUTABLE_WITH_EXCLUSION", _FILTERS), (
        f"the repository the push created has tag mutability {shape!r}"
    )

    second = _manifest(lambda data: _push_blob(ecr, repo, data), f"second image for {repo}")
    moved = ecr.put_image(repositoryName=repo, imageManifest=second, imageTag="snap-1")
    assert moved["image"]["imageId"]["imageDigest"] == _sha(second.encode()), (
        f"re-pointing snap-1 answered digest {moved['image']['imageId']['imageDigest']!r}"
    )
    code, message = _refusal(
        lambda: ecr.put_image(repositoryName=repo, imageManifest=second, imageTag="v1")
    )
    assert (code, message) == (
        "ImageTagAlreadyExistsException",
        f"The image tag 'v1' already exists in the '{repo}' repository and cannot be overwritten "
        f"because the tag is immutable.",
    ), f"re-pointing the non-matching tag v1 answered {(code, message)!r}"

    deadline = time.monotonic() + 60
    while True:
        tags_by_digest = {
            d["imageDigest"]: sorted(d.get("imageTags", []))
            for d in ecr.describe_images(repositoryName=repo)["imageDetails"]
        }
        want = {_sha(first.encode()): ["v1"], _sha(second.encode()): ["snap-1"]}
        if tags_by_digest == want:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"images hold tags {tags_by_digest!r}, expected {want!r}")
        time.sleep(1)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
