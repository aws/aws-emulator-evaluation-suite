"""registry-v2-nested-namespace-repository-round-trips."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

# CreateRepository's pattern admits a name with embedded "/" segments (a registry namespace, e.g.
# "team/project/app"). This exercises whether the registry v2 HTTP surface, whose own path is
# "/v2/<name>/...", correctly treats every "/" up to the final two path components as part of the
# repository name rather than as a path boundary of its own.

DOCKER_V2 = "application/vnd.docker.distribution.manifest.v2+json"
DOCKER_CONFIG = "application/vnd.docker.container.image.v1+json"
DOCKER_LAYER = "application/vnd.docker.image.rootfs.diff.tar.gzip"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _http(method, url, headers=None, data=None):
    """Raw HTTP with redirects suppressed; returns (status, lowercased headers, body)."""
    req = urllib.request.Request(url, method=method, data=data)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with _OPENER.open(req, timeout=60) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read() if hasattr(exc, "read") else b""
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, body


def _sha256_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _rootfs_layer(entries):
    """A deterministic gzip(tar) layer; returns (compressed_bytes, uncompressed_bytes)."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for path, payload in entries:
            info = tarfile.TarInfo(name=path)
            info.size = len(payload)
            info.mtime = 0
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(payload))
    uncompressed = raw.getvalue()
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        gz.write(uncompressed)
    return buf.getvalue(), uncompressed


def _monolithic_blob_push(ctx, registry, name, auth, blob, digest):
    """POST an upload session then PUT the whole blob to it in one shot; asserts both steps."""
    open_status, open_headers, open_body = _http(
        "POST", f"{registry}/v2/{name}/blobs/uploads/", auth, data=b""
    )
    assert open_status == 202, (
        f"opening a blob upload session under {name!r} answered {open_status!r}, not 202: "
        f"{open_body[:300]!r}"
    )
    session = open_headers.get("location") or ""
    if session.startswith("/"):
        session = f"{registry}{session}"
    elif session:
        session = ctx.endpoint_url(session)
    sep = "&" if urllib.parse.urlsplit(session).query else "?"
    put_status, _h, put_body = _http(
        "PUT", f"{session}{sep}digest={digest}",
        {**auth, "Content-Type": "application/octet-stream"}, data=blob,
    )
    assert put_status == 201, (
        f"the monolithic PUT of blob {digest!r} under {name!r} answered {put_status!r}: "
        f"{put_body[:300]!r}"
    )


def _manifest_json(config_digest, config_size, layer_digest, layer_size) -> str:
    return json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": DOCKER_V2,
            "config": {"mediaType": DOCKER_CONFIG, "size": config_size, "digest": config_digest},
            "layers": [{"mediaType": DOCKER_LAYER, "size": layer_size, "digest": layer_digest}],
        },
        sort_keys=True,
    )


def _delete_repo_verified(ecr, name, timeout_s=60):
    """force=True: a repository holding images refuses a plain delete. Confirms it is gone."""
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "RepositoryNotFoundException":
            return
        raise
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            ecr.describe_repositories(repositoryNames=[name])
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "RepositoryNotFoundException":
                return
            raise
        time.sleep(1.0)
    raise AssertionError(f"repository {name!r} still present {timeout_s}s after force delete")


CHECK = "registry-v2-nested-namespace-repository-round-trips"
GROUP = "image-data-plane"
SERVICES = ["ecr"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A three-segment namespaced repository name pushes and pulls over the registry v2 API the
    same way a flat name does, and the AWS API resolves the same manifest and tag.
    """
    ecr = ctx.client("ecr")
    name = "/".join(
        ctx.unique_name(f"sim2real-behav-ecr-ns{i}") for i in range(3)
    )
    created = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]
    ctx.on_cleanup(lambda: _delete_repo_verified(ecr, name))
    assert created["repositoryName"] == name, (
        f"CreateRepository echoed {created['repositoryName']!r}, expected the nested name {name!r}"
    )
    assert created["repositoryUri"].endswith("/" + name), (
        f"the repository URI {created['repositoryUri']!r} does not end with the nested name {name!r}"
    )

    auth_data = ecr.get_authorization_token()["authorizationData"][0]
    registry = ctx.endpoint_url(auth_data["proxyEndpoint"].rstrip("/"))
    auth = {"Authorization": f"Basic {auth_data['authorizationToken']}"}

    layer_gz, layer_raw = _rootfs_layer([("sim2real/nested.txt", b"ecr-nested-namespace\n")])
    layer_digest, layer_size = _sha256_digest(layer_gz), len(layer_gz)
    _monolithic_blob_push(ctx, registry, name, auth, layer_gz, layer_digest)

    config = json.dumps(
        {"architecture": "amd64", "os": "linux", "config": {},
         "rootfs": {"type": "layers", "diff_ids": [_sha256_digest(layer_raw)]}},
        sort_keys=True,
    ).encode()
    config_digest, config_size = _sha256_digest(config), len(config)
    _monolithic_blob_push(ctx, registry, name, auth, config, config_digest)

    manifest = _manifest_json(config_digest, config_size, layer_digest, layer_size)
    manifest_digest = _sha256_digest(manifest.encode())
    tag = "v1"
    m_status, _m_headers, m_body = _http(
        "PUT", f"{registry}/v2/{name}/manifests/{tag}",
        {**auth, "Content-Type": DOCKER_V2}, data=manifest.encode(),
    )
    assert m_status == 201, (
        f"PUT of the manifest under the nested name {name!r} answered {m_status!r}: {m_body[:300]!r}"
    )

    g_status, _g_headers, g_body = _http(
        "GET", f"{registry}/v2/{name}/manifests/{tag}", {**auth, "Accept": DOCKER_V2}
    )
    assert g_status == 200, (
        f"GET of the manifest by tag under the nested name {name!r} answered {g_status!r}: "
        f"{g_body[:300]!r}"
    )
    assert json.loads(g_body) == json.loads(manifest), (
        f"the manifest served back from {name!r} differs from the one pushed: {g_body!r}"
    )

    h_status, h_headers, h_body = _http(
        "HEAD", f"{registry}/v2/{name}/manifests/{tag}", {**auth, "Accept": DOCKER_V2}
    )
    assert h_status == 200, f"HEAD of the manifest under the nested name {name!r} answered {h_status!r}"
    assert h_body == b"", f"HEAD on a manifest returned a body: {h_body[:200]!r}"
    assert h_headers.get("docker-content-digest") == manifest_digest, (
        f"HEAD reported Docker-Content-Digest {h_headers.get('docker-content-digest')!r}, "
        f"expected {manifest_digest!r}"
    )

    tl_status, _tl_headers, tl_body = _http("GET", f"{registry}/v2/{name}/tags/list", auth)
    assert tl_status == 200, (
        f"GET of the tag listing under the nested name {name!r} answered {tl_status!r}: "
        f"{tl_body[:300]!r}"
    )
    tags_listing = json.loads(tl_body)
    assert tags_listing.get("name") == name, (
        f"the tag listing names repository {tags_listing.get('name')!r}, expected the nested "
        f"name {name!r} verbatim"
    )
    assert tags_listing.get("tags") == [tag], (
        f"the tag listing holds {tags_listing.get('tags')!r}, expected exactly [{tag!r}]"
    )

    described = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert len(described) == 1 and described[0]["repositoryName"] == name, (
        f"DescribeRepositories({name!r}) returned {described!r}"
    )
    listed_images = ecr.list_images(repositoryName=name)["imageIds"]
    assert listed_images == [{"imageDigest": manifest_digest, "imageTag": tag}], (
        f"ListImages on the nested repository returned {listed_images!r}, expected one image at "
        f"digest {manifest_digest!r} tagged {tag!r}"
    )
    fetched = ecr.batch_get_image(
        repositoryName=name, imageIds=[{"imageTag": tag}]
    )["images"][0]
    assert fetched["imageId"]["imageDigest"] == manifest_digest, (
        f"BatchGetImage resolved {name!r}:{tag} to {fetched['imageId']['imageDigest']!r}, "
        f"expected {manifest_digest!r}"
    )
    assert json.loads(fetched["imageManifest"]) == json.loads(manifest), (
        "BatchGetImage returned a manifest that differs from the one pushed over the registry "
        "v2 API"
    )

    blob_status, blob_headers, blob_body = _http(
        "GET", f"{registry}/v2/{name}/blobs/{layer_digest}", auth
    )
    assert blob_status == 307, (
        f"GET of the layer blob under the nested name {name!r} answered {blob_status!r} instead "
        f"of the 307 redirect to a presigned download: {blob_body[:300]!r}"
    )
    dl_status, _dl_headers, blob = _http("GET", ctx.endpoint_url(blob_headers["location"]))
    assert dl_status == 200, f"the presigned layer download answered {dl_status!r}"
    assert _sha256_digest(blob) == layer_digest, (
        f"the downloaded layer hashes to {_sha256_digest(blob)!r}, not the pushed digest "
        f"{layer_digest!r}"
    )
    assert gzip.decompress(blob) == layer_raw, (
        "the layer served from the nested repository does not gunzip to the bytes pushed into it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
