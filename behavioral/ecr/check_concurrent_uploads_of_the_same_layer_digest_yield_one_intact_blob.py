"""concurrent-uploads-of-the-same-layer-digest-yield-one-intact-blob."""
from __future__ import annotations

import concurrent.futures
import gzip
import hashlib
import io
import tarfile
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags


_SUCCEEDED = object()


def _error_code(fn):
    """Call fn(); return its botocore error code, or the _SUCCEEDED sentinel (which no error
    code can equal) when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code")
    return _SUCCEEDED


def _create_repo(ecr, ctx, scenario, name=None, **kwargs):
    """CreateRepository + register a verified force-delete teardown; returns the repository dict."""
    name = name or ctx.unique_name("sim2real-behav-ecr-repo-")
    resp = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": scenario}], **kwargs
    )
    ctx.on_cleanup(lambda: _delete_repo_verified(ecr, name))
    return resp["repository"]


def _delete_repo_verified(ecr, name, timeout_s=60):
    """force=True is required: a repository holding images refuses a plain delete. ctx.on_cleanup
    swallows exceptions, so print before raising -- otherwise a failed delete leaks in silence."""
    code = _error_code(lambda: ecr.delete_repository(repositoryName=name, force=True))
    if code == "RepositoryNotFoundException":
        return
    if code is not _SUCCEEDED:
        print(f"LEAK: delete_repository({name}, force=True) failed with {code!r}")
        raise AssertionError(f"could not delete repository {name}: {code!r}")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if _error_code(
            lambda: ecr.describe_repositories(repositoryNames=[name])
        ) == "RepositoryNotFoundException":
            return
        time.sleep(1.0)
    print(f"LEAK: repository {name} still present {timeout_s}s after force delete")
    raise AssertionError(f"repository {name} still present {timeout_s}s after force delete")


def _sha256_digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _gzip_tar(entries):
    """A real OCI/docker rootfs layer: gzip(tar) built with stdlib only, deterministic bytes."""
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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _http(method, url, headers=None, data=None):
    """Raw HTTP; returns (status, lowercased-headers, body). 3xx and 4xx/5xx are returned, not raised."""
    req = urllib.request.Request(url, method=method, data=data)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with _OPENER.open(req) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read() if hasattr(exc, "read") else b""
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, body


def _registry_host(ctx):
    """The target's registry base URL: GetAuthorizationToken's proxyEndpoint, on the target."""
    data = ctx.client("ecr").get_authorization_token()["authorizationData"][0]
    return ctx.endpoint_url(data["proxyEndpoint"].rstrip("/"))


def _basic_auth(ecr):
    """GetAuthorizationToken's authorizationToken is already base64('AWS:<password>'), so it is
    the HTTP Basic credential verbatim."""
    data = ecr.get_authorization_token()["authorizationData"][0]
    return {"Authorization": f"Basic {data['authorizationToken']}"}, data["proxyEndpoint"]


def _fetch_blob(ctx, registry, repo, digest, auth):
    """Blob GET is a 307 to presigned S3; follow it WITHOUT the Authorization header, exactly as
    a conforming client does -- forwarding it makes S3 answer InvalidArgument."""
    status, headers, body = _http("GET", f"{registry}/v2/{repo}/blobs/{digest}", auth)
    assert status == 307, f"blob GET for {digest} answered {status!r}: {body[:300]!r}"
    dl_status, _dl_headers, blob = _http("GET", ctx.endpoint_url(headers["location"]))
    assert dl_status == 200, f"presigned blob download for {digest} answered {dl_status!r}"
    return blob


CHECK = "concurrent-uploads-of-the-same-layer-digest-yield-one-intact-blob"
GROUP = 'concurrency'
SERVICES = ['ecr']


@tags("axis:happy-path", "concern:data-plane", "dp:endpoint", "plane:data", "cap:c1")
def run(ctx) -> None:
    """Four concurrent uploads of the same layer commit it once, the other CompleteLayerUpload
    calls are refused LayerAlreadyExistsException with the exact message, and one AVAILABLE layer
    of the right size remains that hashes to the digest and gunzips to the tar."""
    ecr = ctx.client("ecr")
    registry = _registry_host(ctx)
    created = _create_repo(ecr, ctx, "concurrent-layer-upload")
    repo, registry_id = created["repositoryName"], created["registryId"]

    layer_gz, layer_raw = _gzip_tar([
        ("sim2real/hello.txt", b"ecr-concurrent-layer-upload\n"),
        ("sim2real/second.txt", b"a second entry so the tar spans more than one block\n"),
    ])
    digest = _sha256_digest(layer_gz)
    before = ecr.batch_check_layer_availability(
        repositoryName=repo, layerDigests=[digest])["layers"][0]
    assert before["layerAvailability"] == "UNAVAILABLE", (
        f"the layer already existed before the race, so nothing below is evidence: {before!r}"
    )

    def _push_once(_worker):
        """One complete, independent initiate/upload/complete sequence over the same bytes;
        "committed", or the refusal's (code, message, upload id)."""
        upload_id = None
        try:
            upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
            ecr.upload_layer_part(
                repositoryName=repo, uploadId=upload_id, partFirstByte=0,
                partLastByte=len(layer_gz) - 1, layerPartBlob=layer_gz)
            committed = ecr.complete_layer_upload(
                repositoryName=repo, uploadId=upload_id, layerDigests=[digest])
            assert committed["layerDigest"] == digest, (
                f"CompleteLayerUpload committed {committed.get('layerDigest')!r}, not {digest!r}"
            )
            return "committed"
        except ClientError as exc:
            err = exc.response.get("Error", {})
            return err.get("Code"), err.get("Message"), upload_id

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = [f.result() for f in [pool.submit(_push_once, i) for i in range(4)]]

    assert outcomes.count("committed") == 1, (
        f"{outcomes.count('committed')} of four concurrent uploads of the SAME digest were "
        f"accepted as commits (outcomes={outcomes!r}); a content-addressed store commits a given "
        f"digest once"
    )
    assert {o[0] for o in outcomes if o != "committed"} == {"LayerAlreadyExistsException"}, (
        f"a losing concurrent upload failed for a reason other than the layer already existing: "
        f"{outcomes!r}"
    )
    for outcome in outcomes:
        if outcome != "committed":
            _, message, upload_id = outcome
            assert message == _exists_message(upload_id, repo, registry_id), (
                f"a losing concurrent upload was refused with {message!r}")

    layers = ecr.batch_check_layer_availability(
        repositoryName=repo, layerDigests=[digest])["layers"]
    assert len(layers) == 1, (
        f"the racing uploads produced more than one entry for a single digest: {layers!r}"
    )
    assert layers[0]["layerDigest"] == digest, (
        f"the surviving entry is not the digest that was uploaded: {layers[0]!r}"
    )
    assert layers[0]["layerAvailability"] == "AVAILABLE", (
        f"after four uploads of the same bytes the layer is not AVAILABLE: {layers[0]!r}"
    )
    assert layers[0]["layerSize"] == len(layer_gz), (
        f"the deduplicated blob has the wrong size ({layers[0].get('layerSize')!r} vs "
        f"{len(layer_gz)!r}); a store that appended the racing bodies rather than deduplicating "
        f"them would land on a multiple of this"
    )

    # The content survived the race, not just the bookkeeping.
    auth, _proxy = _basic_auth(ecr)
    blob = _fetch_blob(ctx, registry, repo, digest, auth)
    assert _sha256_digest(blob) == digest, (
        f"the racing uploads corrupted the stored blob: it now hashes to "
        f"{_sha256_digest(blob)!r}, not {digest!r}"
    )
    assert len(blob) == len(layer_gz), (
        f"the stored blob is {len(blob)!r} bytes, uploaded {len(layer_gz)!r}"
    )
    assert gzip.decompress(blob) == layer_raw, (
        "the blob left by the racing uploads no longer gunzips to the uploaded tar"
    )

    # A fifth, uncontended upload of the same digest is refused for the same reason, which is what
    # shows the three refusals above were the deduplication rule and not a contention artefact.
    settled = _push_once("sequential")
    assert settled[0] == "LayerAlreadyExistsException", (
        f"a sequential re-upload of an existing digest returned {settled!r}; the refusals during "
        f"the race were therefore not the store's steady-state rule"
    )
    assert settled[1] == _exists_message(settled[2], repo, registry_id), (
        f"a sequential re-upload of an existing digest was refused with {settled[1]!r}")


def _exists_message(upload_id, repo, registry_id):
    """CompleteLayerUpload's LayerAlreadyExistsException message for this upload."""
    return (f"Layer with upload id '{upload_id}' already exists in the repository with name "
            f"'{repo}' in registry with id '{registry_id}'")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
