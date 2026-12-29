"""registry-v2-basic-credential-under-a-username-other-than-aws-rejected."""
from __future__ import annotations

import base64
import hashlib
import json

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "registry-v2-basic-credential-under-a-username-other-than-aws-rejected"
GROUP = "registry-auth"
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


def _get(ctx, url, credential):
    """One manifest GET with a Basic credential; returns (status, headers, body)."""
    try:
        resp = requests.get(
            url,
            headers={"Authorization": f"Basic {credential}", "Accept": _MANIFEST_TYPE},
            timeout=60, allow_redirects=False, verify=ctx.http_verify,
        )
    except (requests.ConnectionError, requests.Timeout) as exc:
        raise AssertionError(f"nothing answered GET {url}: {exc}") from exc
    return resp.status_code, resp.headers, resp.content


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The registry refuses a manifest pull whose Basic credential pairs the token's password with
    a username other than AWS, serving no manifest; the token's own AWS pair pulls the image.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/registry_auth.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-ecr-v2user-").lower()
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _drop_repository(ecr, repo))

    layer_digest, layer_size = _blob(ecr, repo, b"username check layer\n")
    config_digest, config_size = _blob(
        ecr, repo, json.dumps({"architecture": "amd64", "os": "linux"}).encode()
    )
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": _MANIFEST_TYPE,
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": config_size, "digest": config_digest},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": layer_size, "digest": layer_digest}],
    })
    ecr.put_image(repositoryName=repo, imageManifest=manifest, imageTag="stable")

    auth = ecr.get_authorization_token()["authorizationData"][0]
    assert not (p := ctx.published_url_mismatch(auth["proxyEndpoint"])), p
    registry = ctx.endpoint_url(auth["proxyEndpoint"]).rstrip("/")
    url = f"{registry}/v2/{repo}/manifests/stable"

    user, sep, password = base64.b64decode(auth["authorizationToken"]).decode().partition(":")
    assert (user, bool(sep), bool(password)) == ("AWS", True, True), (
        f"the authorization token does not decode to AWS:<password>: user {user!r}, "
        f"separator {bool(sep)}, password present {bool(password)}"
    )

    status, _headers, body = _get(ctx, url, auth["authorizationToken"])
    assert (status, body) == (200, manifest.encode()), (
        f"the token's own AWS credential did not pull the manifest: {status} {body[:300]!r}"
    )

    other = base64.b64encode(f"puller:{password}".encode()).decode()
    status, headers, body = _get(ctx, url, other)
    assert (status, body) == (401, b"Not Authorized\n"), (
        f"a Basic credential under username 'puller' answered {status!r} {body[:300]!r}, "
        f"expected 401 b'Not Authorized\\n'"
    )
    challenge = headers.get("WWW-Authenticate")
    expected = (f'Basic realm="{auth["proxyEndpoint"].rstrip("/")}/",'
                f'service="ecr.amazonaws.com"')
    assert challenge == expected, (
        f"the refusal's WWW-Authenticate is {challenge!r}, expected {expected!r}"
    )
    assert "Docker-Content-Digest" not in headers, (
        f"the refused pull still named a manifest digest: {headers.get('Docker-Content-Digest')!r}"
    )

    status, _headers, body = _get(ctx, url, auth["authorizationToken"])
    assert (status, body) == (200, manifest.encode()), (
        f"the AWS credential no longer pulls after the refusal: {status} {body[:300]!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
