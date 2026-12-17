"""registry-v2-cancelled-upload-session-is-dead-and-leaves-no-blob."""
from __future__ import annotations

import hashlib
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

# ECR's /v2/ registry has no upload-session cancellation route: DELETE on a live session answers a
# plain-text "404 page not found" rather than the distribution-spec JSON error envelope, and the
# session stays usable. A PATCH answers 201 with a bare `0-<n>` Range header, and every layer part but
# the last must be >= 5 MiB, so the payload is staged as a single PATCH.


CHUNK = 4096


def _sha256_digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _create_repo(ecr, ctx, scenario):
    name = ctx.unique_name("sim2real-behav-ecr-repo-")
    ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": scenario}])
    ctx.on_cleanup(lambda: _delete_repo_verified(ecr, name))
    return name


def _delete_repo_verified(ecr, name, timeout_s=40):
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


def _open_session(ctx, registry, repo, auth, label):
    status, headers, body = _http("POST", f"{registry}/v2/{repo}/blobs/uploads/", auth,
                                  data=b"")
    assert status == 202, (
        f"the registry refused to open the {label} upload session: {status!r} {body[:300]!r}"
    )
    location = headers.get("location") or ""
    assert location, f"the {label} upload session carried no Location header: {headers!r}"
    return _absolute(ctx, registry, location)


def _patch(session, auth, chunk, first_byte, label):
    status, headers, body = _http(
        "PATCH", session,
        {
            **auth,
            "Content-Type": "application/octet-stream",
            "Content-Range": f"{first_byte}-{first_byte + len(chunk) - 1}",
        },
        data=chunk,
    )
    return status, headers, body, label


def _with_digest(session, digest):
    parsed = urllib.parse.urlsplit(session)
    separator = "&" if parsed.query else "?"
    return f"{session}{separator}digest={digest}"


CHECK = "registry-v2-cancelled-upload-session-is-dead-and-leaves-no-blob"
GROUP = "image-data-plane"
SERVICES = ["ecr"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """DELETE of a live /v2/ upload session answers ECR's plain-text 404 for an unregistered route, and a
    commit PUT to the same session afterwards still lands the blob: ECR does not implement upload
    cancellation, so a target that kills the session diverges from it."""
    ecr = ctx.client("ecr")
    registry = _registry_host(ctx)
    repo = _create_repo(ecr, ctx, "v2-upload-cancel")
    auth = _basic_auth(ecr)

    payload = bytes((i * 31 + 7) % 251 for i in range(2 * CHUNK))
    digest = _sha256_digest(payload)

    # Nothing is in the store yet: this is what makes UNAVAILABLE below evidence rather than a
    # coincidence, and AVAILABLE at the end a real state change.
    before = ecr.batch_check_layer_availability(repositoryName=repo, layerDigests=[digest])["layers"]
    assert [layer["layerAvailability"] for layer in before] == ["UNAVAILABLE"], (
        f"the blob {digest!r} is already in {repo!r} before anything was uploaded: {before!r}"
    )

    # ---- Positive control: open a session and stage the whole payload as a single PATCH (the
    # one-and-only, hence last, part -- exempt from the 5-MiB-minimum-part rule). ----
    doomed = _open_session(ctx, registry, repo, auth, "doomed")
    p_status, p_headers, p_body, _label = _patch(doomed, auth, payload, 0, "doomed")
    assert p_status == 201, (
        f"the registry refused the staging PATCH of a doomed session: {p_status!r} "
        f"{p_body[:300]!r}; real ECR answers 201 here, not the OCI spec's 202"
    )
    assert p_headers.get("range") == f"0-{len(payload) - 1}", (
        f"after staging {len(payload)} bytes the session reports Range "
        f"{p_headers.get('range')!r}, expected '0-{len(payload) - 1}' (ECR's bare N-M form, no "
        f"'bytes=' prefix); a resuming client would restart at the wrong offset"
    )

    # ---- The withdrawn capability: DELETE never kills the session. ----
    d_status, d_headers, d_body = _http("DELETE", doomed, auth)
    assert d_status == 404, (
        f"DELETE on a live upload session returned {d_status!r}, expected 404: {d_body[:300]!r}. "
        f"If real ECR now answers 202 here, upload cancellation has shipped and this check's "
        f"polarity must be flipped back"
    )
    content_type = d_headers.get("content-type", "")
    assert content_type.startswith("text/plain"), (
        f"the DELETE refusal's Content-Type is {content_type!r}, expected 'text/plain...': a "
        f"real distribution-protocol refusal is always {{'errors':[...]}} JSON, so text/plain "
        f"here is the fingerprint of a route ECR never registered, not a modeled rejection"
    )
    assert "page not found" in d_body.decode("utf-8", "replace").lower(), (
        f"the DELETE refusal body is {d_body[:300]!r}, expected Go's default 'page not found' "
        f"text; a different body would mean ECR now has an actual handler for this route"
    )

    # ---- The session survives the cancellation attempt: the staged bytes still commit. ----
    commit_status, commit_headers, commit_body = _http(
        "PUT", _with_digest(doomed, digest), auth, data=b"")
    assert commit_status == 201, (
        f"the 'cancelled' session refused to commit the very bytes it was staging before the "
        f"DELETE: {commit_status!r} {commit_body[:300]!r}; if DELETE genuinely killed the "
        f"session this commit should 404 with BLOB_UPLOAD_UNKNOWN instead"
    )
    assert commit_headers.get("docker-content-digest") == digest, (
        f"the session committed the blob under {commit_headers.get('docker-content-digest')!r}, "
        f"not {digest!r}"
    )

    # Terminal read: an independent read at the destination, via the AWS API, plus the real bytes.
    committed = {
        layer["layerDigest"]: layer
        for layer in ecr.batch_check_layer_availability(
            repositoryName=repo, layerDigests=[digest]
        )["layers"]
    }
    assert committed[digest]["layerAvailability"] == "AVAILABLE", (
        f"the AWS API reports {committed[digest]!r} for the blob the 'cancelled' session "
        f"committed; a genuinely-dead session could never have produced this"
    )
    assert committed[digest]["layerSize"] == len(payload), (
        f"the AWS API reports layerSize {committed[digest].get('layerSize')!r} for a blob "
        f"staged as {len(payload)} bytes"
    )
    url = ecr.get_download_url_for_layer(repositoryName=repo, layerDigest=digest)["downloadUrl"]
    dl_status, _dl_headers, blob = _http("GET", ctx.endpoint_url(url))
    assert dl_status == 200, f"the presigned layer URL returned {dl_status!r}: {blob[:200]!r}"
    assert blob == payload, (
        f"the committed blob is {len(blob)} bytes and does not equal the {len(payload)} bytes "
        f"staged before the failed cancellation"
    )
    assert _sha256_digest(blob) == digest, (
        f"the served blob hashes to {_sha256_digest(blob)!r} at reference {digest!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
