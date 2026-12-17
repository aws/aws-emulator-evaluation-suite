"""registry-v2-image-index-accept-negotiation-and-child-sizes."""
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

# Over /v2/, GET of a tag pointing at an OCI image index returns the index media type and the index
# bytes verbatim, HEAD reports its digest and length (ECR emits Docker-Content-Digest on HEAD, not on
# GET), and every child entry is served verbatim at the size and digest the index declared. The leg
# where Accept lists only single-platform types is not asserted: the OCI spec permits either answer.


OCI_INDEX = "application/vnd.oci.image.index.v1+json"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
OCI_LAYER_GZIP = "application/vnd.oci.image.layer.v1.tar+gzip"
DOCKER_V2 = "application/vnd.docker.distribution.manifest.v2+json"
DOCKER_MANIFEST_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"

ARCHES = ("amd64", "arm64")


def _sha256_digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _gzip_tar(entries):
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


def _create_repo(ecr, ctx, scenario, **kwargs):
    name = ctx.unique_name("sim2real-behav-ecr-repo-")
    resp = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": scenario}], **kwargs
    )
    ctx.on_cleanup(lambda: _delete_repo_verified(ecr, name))
    return resp["repository"]


def _delete_repo_verified(ecr, name, timeout_s=45):
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "RepositoryNotFoundException":
            return
        print(f"LEAK: delete_repository({name}, force=True) failed with {code!r}")
        raise AssertionError(f"could not delete repository {name}: {code!r}") from exc
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            ecr.describe_repositories(repositoryNames=[name])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RepositoryNotFoundException":
                return
        time.sleep(1.0)
    print(f"LEAK: repository {name} still present {timeout_s}s after force delete")
    raise AssertionError(f"repository {name} still present {timeout_s}s after force delete")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _http(method, url, headers=None, data=None):
    req = urllib.request.Request(url, method=method, data=data)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with _OPENER.open(req, timeout=60) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read() if hasattr(exc, "read") else b""
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, body
    except urllib.error.URLError as exc:
        raise AssertionError(f"the ECR registry endpoint {url} is unreachable: {exc}") from exc


def _registry_host(ctx):
    """The target's registry base URL: GetAuthorizationToken's proxyEndpoint, on the target."""
    data = ctx.client("ecr").get_authorization_token()["authorizationData"][0]
    return ctx.endpoint_url(data["proxyEndpoint"].rstrip("/"))


def _basic_auth(ecr):
    data = ecr.get_authorization_token()["authorizationData"][0]
    return {"Authorization": f"Basic {data['authorizationToken']}"}


def _absolute(ctx, registry, location):
    if location.startswith("/"):
        return f"{registry}{location}"
    return ctx.endpoint_url(location) if location else location


def _push_blob_over_v2(ctx, registry, repo, auth, blob, digest):
    status, headers, body = _http("POST", f"{registry}/v2/{repo}/blobs/uploads/", auth,
                                  data=b"")
    assert status == 202, (
        f"the registry refused to open an upload session for {digest}: {status!r} {body[:300]!r}"
    )
    session = _absolute(ctx, registry, headers.get("location") or "")
    parsed = urllib.parse.urlsplit(session)
    separator = "&" if parsed.query else "?"
    put_status, put_headers, put_body = _http(
        "PUT", f"{session}{separator}digest={digest}",
        {**auth, "Content-Type": "application/octet-stream"}, data=blob)
    assert put_status == 201, (
        f"the monolithic PUT of blob {digest} was refused: {put_status!r} {put_body[:300]!r}"
    )
    assert put_headers.get("docker-content-digest") == digest, (
        f"the registry committed the blob under {put_headers.get('docker-content-digest')!r}, not "
        f"{digest!r}"
    )


def _oci_config(arch, diff_id):
    return json.dumps(
        {
            "architecture": arch,
            "os": "linux",
            "config": {},
            "history": [],
            "rootfs": {"type": "layers", "diff_ids": [diff_id]},
        },
        sort_keys=True,
    ).encode()


def _oci_manifest(config_digest, config_size, layer_digest, layer_size):
    return json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {"mediaType": OCI_CONFIG, "size": config_size, "digest": config_digest},
            "layers": [
                {"mediaType": OCI_LAYER_GZIP, "size": layer_size, "digest": layer_digest}
            ],
        },
        sort_keys=True,
    )


def _oci_index(children):
    return json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": OCI_INDEX,
            "manifests": [
                {
                    "mediaType": OCI_MANIFEST,
                    "digest": child["digest"],
                    "size": child["size"],
                    "platform": {"architecture": child["arch"], "os": "linux"},
                }
                for child in children
            ],
        },
        sort_keys=True,
    )


def _distribution_error_code(body):
    return json.loads(body)["errors"][0]["code"]


CHECK = "registry-v2-image-index-accept-negotiation-and-child-sizes"
GROUP = "image-data-plane"
SERVICES = ["ecr"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An OCI image index served over /v2/ carries the index media type and its own digest on HEAD, and
    every child is served verbatim with the Content-Length and digest the index declared -- the
    agreement containerd verifies before it accepts a child."""
    ecr = ctx.client("ecr")
    registry = _registry_host(ctx)
    repo = _create_repo(ecr, ctx, "v2-image-index")["repositoryName"]
    auth = _basic_auth(ecr)
    base = f"{registry}/v2/{repo}/manifests"

    layer_gz, layer_raw = _gzip_tar([("sim2real/multi-arch.txt", b"ecr-v2-index\n")])
    layer_digest, layer_size = _sha256_digest(layer_gz), len(layer_gz)
    diff_id = _sha256_digest(layer_raw)
    _push_blob_over_v2(ctx, registry, repo, auth, layer_gz, layer_digest)

    children = []
    for arch in ARCHES:
        config = _oci_config(arch, diff_id)
        config_digest, config_size = _sha256_digest(config), len(config)
        _push_blob_over_v2(ctx, registry, repo, auth, config, config_digest)
        manifest = _oci_manifest(config_digest, config_size, layer_digest, layer_size)
        manifest_bytes = manifest.encode()
        child_digest = _sha256_digest(manifest_bytes)
        # Children go up UNTAGGED, addressed by their own digest — exactly how a real multi-arch
        # push commits them.
        status, headers, body = _http("PUT", f"{base}/{child_digest}",
                                     {**auth, "Content-Type": OCI_MANIFEST}, data=manifest_bytes)
        assert status == 201, (
            f"the registry refused the {arch} child manifest at its own digest {child_digest!r}: "
            f"{status!r} {body[:300]!r}"
        )
        assert headers.get("docker-content-digest") == child_digest, (
            f"the {arch} child was committed under "
            f"{headers.get('docker-content-digest')!r}, not {child_digest!r}"
        )
        children.append(
            {
                "arch": arch,
                "digest": child_digest,
                "size": len(manifest_bytes),
                "manifest": manifest,
                "config_digest": config_digest,
            }
        )
    assert children[0]["digest"] != children[1]["digest"], (
        f"the two per-architecture children hash to the same digest {children[0]['digest']!r}; the "
        f"index would not be multi-platform"
    )

    index = _oci_index(children)
    index_bytes = index.encode()
    index_digest = _sha256_digest(index_bytes)
    i_status, i_headers, i_body = _http("PUT", f"{base}/multi",
                                      {**auth, "Content-Type": OCI_INDEX}, data=index_bytes)
    assert i_status == 201, (
        f"the registry refused an OCI image index push at tag 'multi': {i_status!r} "
        f"{i_body[:300]!r}"
    )
    assert i_headers.get("docker-content-digest") == index_digest, (
        f"the index was committed under {i_headers.get('docker-content-digest')!r}, not the content "
        f"digest of the bytes pushed ({index_digest!r})"
    )

    # --- Leg 1: the tag serves the INDEX, not a platform image, when the client accepts an index.
    accept_index = ", ".join((OCI_INDEX, DOCKER_MANIFEST_LIST, OCI_MANIFEST, DOCKER_V2))
    g_status, g_headers, served_index = _http("GET", f"{base}/multi",
                                             {**auth, "Accept": accept_index})
    assert g_status == 200, (
        f"the registry refused to serve the index at tag 'multi': {g_status!r} "
        f"{served_index[:300]!r}"
    )
    assert g_headers.get("content-type") == OCI_INDEX, (
        f"the tag was served as Content-Type {g_headers.get('content-type')!r}; a client that "
        f"accepts an index and asks for a multi-arch tag must be handed the index media type "
        f"{OCI_INDEX!r}, or it will try to run a manifest list as a single image"
    )
    assert served_index == index_bytes, (
        f"the served index differs from the bytes pushed; a re-serialised index has a different "
        f"digest than every client pinned. Served {served_index[:300]!r}"
    )

    h_status, h_headers, h_body = _http("HEAD", f"{base}/multi", {**auth, "Accept": accept_index})
    assert h_status == 200, f"HEAD on the index tag failed: {h_status!r} {h_headers!r}"
    assert h_body == b"", f"HEAD on the index returned a body: {h_body[:200]!r}"
    assert h_headers.get("docker-content-digest") == index_digest, (
        f"HEAD reports Docker-Content-Digest {h_headers.get('docker-content-digest')!r} for an "
        f"index whose bytes hash to {index_digest!r}; a client that trusts the header pins the "
        f"wrong content"
    )
    assert h_headers.get("content-length") == str(len(index_bytes)), (
        f"HEAD reports Content-Length {h_headers.get('content-length')!r} for an index of "
        f"{len(index_bytes)} bytes"
    )

    # --- Leg 2: every declared entry resolves, with the size the index committed to.
    entries = json.loads(served_index)["manifests"]
    assert len(entries) == len(children), (
        f"the served index lists {len(entries)} entries, expected {len(children)}"
    )
    by_arch = {child["arch"]: child for child in children}
    assert {e["platform"]["architecture"] for e in entries} == set(by_arch), (
        f"the served index declares platforms "
        f"{[e['platform'] for e in entries]!r}, expected {sorted(by_arch)}"
    )
    for entry in entries:
        arch = entry["platform"]["architecture"]
        expected = by_arch[arch]
        assert entry["digest"] == expected["digest"], (
            f"the index entry for {arch} points at {entry['digest']!r}, expected "
            f"{expected['digest']!r}"
        )
        assert entry["size"] == expected["size"], (
            f"the index entry for {arch} declares size {entry['size']!r}, but the child manifest is "
            f"{expected['size']} bytes"
        )
        c_status, c_headers, child_body = _http(
            "GET", f"{base}/{entry['digest']}", {**auth, "Accept": OCI_MANIFEST})
        assert c_status == 200, (
            f"the {arch} child {entry['digest']!r} declared by the index does not resolve over "
            f"/v2/: {c_status!r} {child_body[:300]!r}"
        )
        assert child_body.decode() == expected["manifest"], (
            f"the {arch} child manifest came back modified: {child_body[:300]!r}"
        )
        assert len(child_body) == entry["size"], (
            f"the registry served {len(child_body)} bytes for the {arch} child but the index "
            f"declared size {entry['size']}; containerd refuses a child whose length disagrees "
            f"with its index entry, so this image is unpullable by a real client"
        )
        assert c_headers.get("content-type") == OCI_MANIFEST, (
            f"the {arch} child was served as {c_headers.get('content-type')!r}, expected "
            f"{OCI_MANIFEST!r}"
        )
        assert json.loads(child_body)["config"]["digest"] == expected["config_digest"], (
            f"the {arch} entry resolved to a manifest whose config digest is "
            f"{json.loads(child_body)['config']['digest']!r}, not the {arch} config "
            f"{expected['config_digest']!r}; the index points at the wrong platform"
        )
        ch_status, ch_headers, ch_body = _http(
            "HEAD", f"{base}/{entry['digest']}", {**auth, "Accept": OCI_MANIFEST})
        assert ch_status == 200 and ch_body == b"", (
            f"HEAD on the {arch} child returned {ch_status!r} with body {ch_body[:200]!r}"
        )
        assert ch_headers.get("docker-content-digest") == entry["digest"], (
            f"HEAD on the {arch} child reports Docker-Content-Digest "
            f"{ch_headers.get('docker-content-digest')!r}, expected {entry['digest']!r}"
        )
        assert ch_headers.get("content-length") == str(entry["size"]), (
            f"HEAD on the {arch} child reports Content-Length "
            f"{ch_headers.get('content-length')!r}, expected {entry['size']}"
        )

    # --- Leg 3: an absent child digest is not fabricated. A target that answers any digest under a
    #     repository with the index (or with a synthesised manifest) fails here.
    absent = _sha256_digest(index_bytes + b"-never-pushed")
    a_status, _a_headers, a_body = _http("GET", f"{base}/{absent}", {**auth, "Accept": OCI_MANIFEST})
    assert a_status == 404, (
        f"the registry answered {a_status!r} for a child digest that was never pushed "
        f"({absent!r}): {a_body[:300]!r}"
    )
    assert _distribution_error_code(a_body) == "MANIFEST_UNKNOWN", (
        f"the distribution error code for an absent child digest is "
        f"{_distribution_error_code(a_body)!r}, expected 'MANIFEST_UNKNOWN'"
    )

    # --- Leg 4: the two protocols agree, and only the index is tagged.
    listed = ecr.list_images(repositoryName=repo)["imageIds"]
    digests = {i["imageDigest"] for i in listed}
    assert digests == {index_digest} | {c["digest"] for c in children}, (
        f"ListImages reports {sorted(digests)}, expected the index plus its two children"
    )
    tagged = {i["imageDigest"] for i in listed if i.get("imageTag")}
    assert tagged == {index_digest}, (
        f"tagged digests are {sorted(tagged)}; only the index carries the 'multi' tag"
    )
    aws_index = ecr.batch_get_image(
        repositoryName=repo, imageIds=[{"imageTag": "multi"}], acceptedMediaTypes=[OCI_INDEX]
    )
    assert aws_index.get("failures", []) == [], (
        f"BatchGetImage could not read the index the registry endpoint accepted: "
        f"{aws_index.get('failures')!r}"
    )
    assert aws_index["images"][0]["imageManifest"] == index, (
        f"the AWS API and the distribution endpoint return different bytes for the same index: "
        f"{aws_index['images'][0]['imageManifest'][:300]!r} vs {index[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
