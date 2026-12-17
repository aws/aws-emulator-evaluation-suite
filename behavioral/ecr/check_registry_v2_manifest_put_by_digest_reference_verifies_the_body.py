"""registry-v2-manifest-put-by-digest-reference-verifies-the-body."""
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

# ECR answers a by-digest manifest PUT whose body does not hash to the URL digest with
# MANIFEST_INVALID, the same code a malformed manifest gets; only the message ("does not match the
# image digest that Amazon ECR has calculated") separates the two, so both are asserted.


DOCKER_V2 = "application/vnd.docker.distribution.manifest.v2+json"
DOCKER_CONFIG = "application/vnd.docker.container.image.v1+json"
DOCKER_LAYER = "application/vnd.docker.image.rootfs.diff.tar.gzip"


def _client_error(fn):
    try:
        result = fn()
    except ClientError as exc:
        return exc.response.get("Error", {})
    raise AssertionError(f"real AWS refuses this call, but it SUCCEEDED and returned {result!r}")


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
        if exc.response.get("Error", {}).get("Code") != "RepositoryNotFoundException":
            raise
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            ecr.describe_repositories(repositoryNames=[name])
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "RepositoryNotFoundException":
                raise
            return
        time.sleep(1.0)
    raise AssertionError(f"repository {name} still present {timeout_s}s after force delete")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _http(method, url, headers=None, data=None):
    """Raw HTTP; returns (status, lowercased-headers, body). 3xx/4xx/5xx returned, not raised.
    Redirects are NOT followed: a blob GET answers 307 to a presigned S3 URL and urllib would
    forward the Authorization header, which S3 rejects."""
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
    """Monolithic blob push over the distribution protocol, so nothing in this check reaches the
    store through the AWS layer-upload API."""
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
        f"the digest the client sent ({digest!r})"
    )


def _docker_manifest(config_digest, config_size, layer_digest, layer_size):
    """A schema-valid Docker manifest v2 with no extra members: ECR validates the manifest schema
    server-side, and real ECR reports BOTH a malformed manifest and a digest/body mismatch as
    MANIFEST_INVALID, so two variants must differ through their CONFIG blob, never through an
    unrecognised field that would confound the two MANIFEST_INVALID causes with each other."""
    return json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": DOCKER_V2,
            "config": {"mediaType": DOCKER_CONFIG, "size": config_size, "digest": config_digest},
            "layers": [
                {"mediaType": DOCKER_LAYER, "size": layer_size, "digest": layer_digest}
            ],
        },
        sort_keys=True,
    )


def _image_config(diff_id, marker):
    """`marker` lands in the config's history, which is a legal, opaque part of an OCI image config,
    so two configs differ in bytes -- and therefore in digest -- while both stay valid."""
    return json.dumps(
        {
            "architecture": "amd64",
            "os": "linux",
            "config": {},
            "history": [{"created_by": f"sim2real {marker}"}],
            "rootfs": {"type": "layers", "diff_ids": [diff_id]},
        },
        sort_keys=True,
    ).encode()


def _distribution_error_code(body):
    """The OCI distribution error envelope: {"errors":[{"code":...}]}. Hard-subscripted, so a
    target that answers with something else fails loudly rather than degrading to no assertion."""
    parsed = json.loads(body)
    return parsed["errors"][0]["code"]


def _distribution_error_message(body):
    return json.loads(body)["errors"][0]["message"]


CHECK = "registry-v2-manifest-put-by-digest-reference-verifies-the-body"
GROUP = "image-data-plane"
SERVICES = ["ecr"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A by-digest manifest PUT whose body does not hash to the URL digest is refused 400 MANIFEST_INVALID
    and stores neither digest, while the identical body PUT at its own digest is accepted and served
    back byte-for-byte, so a client asking for a digest is never served other bytes."""
    ecr = ctx.client("ecr")
    registry = _registry_host(ctx)
    repo = _create_repo(ecr, ctx, "v2-manifest-put-by-digest")["repositoryName"]
    auth = _basic_auth(ecr)

    layer_gz, layer_raw = _gzip_tar([("sim2real/by-digest.txt", b"ecr-v2-put-by-digest\n")])
    layer_digest, layer_size = _sha256_digest(layer_gz), len(layer_gz)
    diff_id = _sha256_digest(layer_raw)
    _push_blob_over_v2(ctx, registry, repo, auth, layer_gz, layer_digest)

    # Two fully VALID manifests, differing only through their config blob. Nothing is malformed
    # anywhere in this check, so a DIGEST_INVALID cannot be confused with a schema objection.
    manifests = {}
    for marker in ("alpha", "beta"):
        config = _image_config(diff_id, marker)
        config_digest, config_size = _sha256_digest(config), len(config)
        _push_blob_over_v2(ctx, registry, repo, auth, config, config_digest)
        body = _docker_manifest(config_digest, config_size, layer_digest, layer_size)
        manifests[marker] = (body, _sha256_digest(body.encode()))
    alpha, alpha_digest = manifests["alpha"]
    beta, beta_digest = manifests["beta"]
    assert alpha_digest != beta_digest, (
        f"the two manifests hash to the same digest {alpha_digest!r}; the mis-referenced push "
        f"below would not be a mismatch"
    )
    base = f"{registry}/v2/{repo}/manifests"

    # Beat 1 — positive control: an untagged, digest-addressed manifest push is accepted at all.
    a_status, a_headers, a_body = _http("PUT", f"{base}/{alpha_digest}",
                                       {**auth, "Content-Type": DOCKER_V2}, data=alpha.encode())
    assert a_status == 201, (
        f"the registry refused a well-formed manifest PUT addressed by its own digest "
        f"{alpha_digest!r}: {a_status!r} {a_body[:300]!r}. Without this beat the refusal below is "
        f"indistinguishable from 'ECR does not accept by-digest manifest pushes at all'"
    )
    assert a_headers.get("docker-content-digest") == alpha_digest, (
        f"the by-digest push was committed under {a_headers.get('docker-content-digest')!r}, not "
        f"{alpha_digest!r}"
    )

    # Beats 2 and 3 — break exactly one thing: put BETA's bytes at ALPHA's digest. Both bodies are
    # valid manifests; the only defect is the reference. Assert the specific error code.
    bad_status, _bad_headers, bad_body = _http(
        "PUT", f"{base}/{alpha_digest}", {**auth, "Content-Type": DOCKER_V2}, data=beta.encode())
    assert bad_status == 400, (
        f"the registry answered {bad_status!r} to a manifest PUT whose body hashes to "
        f"{beta_digest!r} at the URL reference {alpha_digest!r}; expected 400. Body: "
        f"{bad_body[:300]!r}"
    )
    assert _distribution_error_code(bad_body) == "MANIFEST_INVALID", (
        f"the distribution error code for a body/digest mismatch is "
        f"{_distribution_error_code(bad_body)!r}, expected 'MANIFEST_INVALID'; body "
        f"{bad_body[:300]!r}"
    )
    # ECR overloads MANIFEST_INVALID for a malformed manifest AND a digest/body mismatch; only the
    # message text names which one happened, so it is asserted too -- without this, a target that
    # answers MANIFEST_INVALID for the wrong reason (or for every PUT) would pass unnoticed.
    bad_message = _distribution_error_message(bad_body)
    assert "does not match the image digest" in bad_message, (
        f"the MANIFEST_INVALID message does not name a digest mismatch as the cause: "
        f"{bad_message!r}"
    )
    assert alpha_digest in bad_message, (
        f"the MANIFEST_INVALID message does not name the URL's own digest "
        f"({alpha_digest!r}) as the one that failed to match: {bad_message!r}"
    )

    # Beat 4 — effect absent. A store that ignored the mismatch would have overwritten alpha_digest
    # with beta's bytes; one that "helpfully corrected" the reference would have committed
    # beta_digest. Both are wrong, and both are checked, through BOTH protocols.
    beta_error = _client_error(
        lambda: ecr.describe_images(repositoryName=repo, imageIds=[{"imageDigest": beta_digest}])
    )
    assert beta_error.get("Code") == "ImageNotFoundException", (
        f"DescribeImages answered {beta_error!r} for {beta_digest!r} after the PUT that carried "
        f"beta's bytes was refused; expected ImageNotFoundException"
    )
    b_status, _b_headers, b_body = _http("GET", f"{base}/{beta_digest}",
                                        {**auth, "Accept": DOCKER_V2})
    assert b_status == 404, (
        f"the registry serves {beta_digest!r} with HTTP {b_status!r} after refusing the push that "
        f"carried those bytes: {b_body[:300]!r}"
    )
    assert _distribution_error_code(b_body) == "MANIFEST_UNKNOWN", (
        f"the distribution error code for the never-committed digest is "
        f"{_distribution_error_code(b_body)!r}, expected 'MANIFEST_UNKNOWN'"
    )
    held_status, _held_headers, held = _http("GET", f"{base}/{alpha_digest}",
                                            {**auth, "Accept": DOCKER_V2})
    assert held_status == 200 and held.decode() == alpha, (
        f"the reference {alpha_digest!r} no longer serves alpha's bytes after the refused PUT "
        f"aimed beta at it: HTTP {held_status!r}, {held[:300]!r}"
    )
    listed = {i["imageDigest"] for i in ecr.list_images(repositoryName=repo)["imageIds"]}
    assert listed == {alpha_digest}, (
        f"ListImages reports {sorted(listed)} after one accepted and one refused by-digest push; "
        f"expected only {alpha_digest!r}"
    )

    # Beats 5 and 6 — restore the reference and re-issue the IDENTICAL body.
    good_status, good_headers, good_body = _http(
        "PUT", f"{base}/{beta_digest}", {**auth, "Content-Type": DOCKER_V2}, data=beta.encode())
    assert good_status == 201, (
        f"the registry refused beta's bytes at beta's OWN digest {beta_digest!r}, having refused "
        f"them at alpha's: {good_status!r} {good_body[:300]!r}"
    )
    assert good_headers.get("docker-content-digest") == beta_digest, (
        f"the restored push was committed under "
        f"{good_headers.get('docker-content-digest')!r}, not {beta_digest!r}"
    )

    # Terminal read: a different operation (the AWS API) at the destination, and the registry's own
    # GET, must both return exactly the bytes that were accepted, under the right reference.
    detail = ecr.describe_images(
        repositoryName=repo, imageIds=[{"imageDigest": beta_digest}]
    )["imageDetails"][0]
    assert detail["imageDigest"] == beta_digest, (
        f"DescribeImages reports digest {detail.get('imageDigest')!r} for the manifest committed "
        f"as {beta_digest!r}"
    )
    # `.get(..., [])` is safe here: it feeds an exact equality to the empty list, so an absent key
    # and an empty list both mean untagged.
    assert detail.get("imageTags", []) == [], (
        f"a manifest pushed by digest with no tag reports imageTags {detail.get('imageTags')!r}; "
        f"expected none"
    )
    served_status, _served_headers, served = _http("GET", f"{base}/{beta_digest}",
                                                  {**auth, "Accept": DOCKER_V2})
    assert served_status == 200, (
        f"the registry will not serve the manifest it just accepted at {beta_digest!r}: "
        f"{served_status!r} {served[:300]!r}"
    )
    assert served.decode() == beta, (
        f"the registry serves different bytes than were accepted at {beta_digest!r}: "
        f"{served[:300]!r}"
    )
    assert _sha256_digest(served) == beta_digest, (
        f"the served bytes hash to {_sha256_digest(served)!r} at reference {beta_digest!r}; "
        f"content addressing is broken"
    )
    final = {i["imageDigest"] for i in ecr.list_images(repositoryName=repo)["imageIds"]}
    assert final == {alpha_digest, beta_digest}, (
        f"ListImages reports {sorted(final)}; expected exactly the two manifests committed at "
        f"their own digests"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
