"""restrictive-repository-policy-cannot-make-a-public-repo-unpullable."""
from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.request

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "restrictive-repository-policy-cannot-make-a-public-repo-unpullable"
GROUP = 'registry-data-plane'
SERVICES = ['ecr-public']

CONFIG_MEDIA_TYPE = "application/vnd.docker.container.image.v1+json"
LAYER_MEDIA_TYPE = "application/vnd.docker.image.rootfs.diff.tar.gzip"
MANIFEST_MEDIA_TYPE = "application/vnd.docker.distribution.manifest.v2+json"

# The blob path lags PutImage by a few seconds (404 NAME_UNKNOWN until then, up to about 10 s), so
# the baseline blob GET is polled. Exhaustion FAILS.
_PULL_BUDGET_S = 180.0

# NOTE: every byte pushed here is synthetic and meaningless. An ECR Public repository is
# world-visible on gallery.ecr.aws for as long as it exists, so nothing real may be pushed.


def _ecr_public(ctx):
    """ECR Public is a us-east-1-ONLY API (other regions answer `UnsupportedCommandException ...
    only supported in us-east-1`). Pinned through `ctx.client(..., region=)`."""
    return ctx.client("ecr-public", region="us-east-1")


def _create_repository(ctx, ecr, name=None, **kwargs):
    """CreateRepository, registering a force-delete teardown. Returns (name, response)."""
    name = name or ctx.unique_name("sim2real-behav-ecrpub-repo-")
    kwargs.setdefault(
        "tags",
        [
            {"Key": "sim2real:managed", "Value": "true"},
            {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
        ],
    )
    resp = ecr.create_repository(repositoryName=name, **kwargs)
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=name, force=True))
    return name, resp


def _error(fn) -> dict:
    """Call fn() and return the AWS Error (Code and Message). A call that SUCCEEDS raises: a policy real AWS
    refuses being accepted is the over-permissiveness signal itself, and a falsy sentinel would
    hide it behind something that reads like a naming difference."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the call was expected to be refused but SUCCEEDED with {resp!r}")


def _primary_alias(registry) -> str:
    primary = [a for a in registry["aliases"] if a.get("primaryRegistryAlias")]
    assert len(primary) == 1, f"expected exactly one primaryRegistryAlias, got {registry['aliases']!r}"
    return primary[0]["name"]


def _registry_base(ctx, registry) -> str:
    """The base URL serving the OCI Distribution v2 protocol: the host in the registry's own
    registryUri, on the target."""
    return ctx.endpoint_url(registry["registryUri"].split("/", 1)[0]).rstrip("/")


def _sha256_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _upload_blob(ecr, repository_name, data: bytes) -> str:
    digest = _sha256_digest(data)
    upload_id = ecr.initiate_layer_upload(repositoryName=repository_name)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repository_name,
        uploadId=upload_id,
        partFirstByte=0,
        partLastByte=len(data) - 1,
        layerPartBlob=data,
    )
    ecr.complete_layer_upload(
        repositoryName=repository_name, uploadId=upload_id, layerDigests=[digest]
    )
    return digest


def _build_manifest(config_digest, config_size, layer_digest, layer_size) -> str:
    manifest = {
        "schemaVersion": 2,
        "mediaType": MANIFEST_MEDIA_TYPE,
        "config": {"mediaType": CONFIG_MEDIA_TYPE, "size": config_size, "digest": config_digest},
        "layers": [{"mediaType": LAYER_MEDIA_TYPE, "size": layer_size, "digest": layer_digest}],
    }
    return json.dumps(manifest, separators=(",", ":"))


def _http(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


_CHALLENGE_PARAM_RE = re.compile(r'(\w+)="([^"]*)"')


def _token_url(base, scope) -> str:
    """The token URL for ``scope`` at the realm and service the registry's own Bearer challenge on
    ``/v2/`` names."""
    status, headers, _ = _http(f"{base}/v2/")
    challenge = next((v for k, v in headers.items() if k.lower() == "www-authenticate"), "")
    params = dict(_CHALLENGE_PARAM_RE.findall(challenge))
    assert status == 401 and {"realm", "service"} <= params.keys(), (
        f"GET {base}/v2/ must answer the 401 Bearer challenge naming a realm and a service, got "
        f"{status!r} with Www-Authenticate={challenge!r}"
    )
    return f"{params['realm']}?service={params['service']}&scope={scope}"


def _anon_bearer(base, repo_path):
    """A FRESH anonymous pull-scoped bearer. Freshness matters: a token minted before the policy
    change could carry a pre-authorized grant and mask the very thing under test."""
    status, _, body = _http(_token_url(base, f"repository:{repo_path}:pull"))
    assert status == 200, (
        f"the anonymous token exchange answered {status!r} {body[:200]!r}; a restrictive repository "
        f"policy must not even affect the token exchange"
    )
    return json.loads(body)["token"]


def _pull_manifest_and_blob(base, repo_path, tag, layer_digest, budget_s):
    """Pull the tag and the layer blob anonymously, polling each to 200. Exhaustion FAILS."""
    bearer = _anon_bearer(base, repo_path)
    manifest_headers = {"Authorization": f"Bearer {bearer}", "Accept": MANIFEST_MEDIA_TYPE}
    blob_headers = {"Authorization": f"Bearer {bearer}", "Accept": "*/*"}

    deadline = time.time() + budget_s
    m_status, _, m_body = _http(f"{base}/v2/{repo_path}/manifests/{tag}", manifest_headers)
    while m_status != 200 and time.time() < deadline:
        time.sleep(2.0)
        m_status, _, m_body = _http(f"{base}/v2/{repo_path}/manifests/{tag}", manifest_headers)
    b_status, _, b_body = _http(f"{base}/v2/{repo_path}/blobs/{layer_digest}", blob_headers)
    while b_status != 200 and time.time() < deadline:
        time.sleep(2.0)
        b_status, _, b_body = _http(f"{base}/v2/{repo_path}/blobs/{layer_digest}", blob_headers)
    return (m_status, m_body), (b_status, b_body)


@tags(
    "axis:happy-path",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
    "cap:c1",
)
def run(ctx) -> None:
    """An ECR Public repository policy cannot make a public repository unpullable: after an explicit
    Deny on ecr-public:BatchGetImage is stored, an anonymous pull still returns the identical manifest
    and layer, and a policy with an explicit Resource is refused without disturbing the stored one.
    """
    ecr = _ecr_public(ctx)
    registry = ecr.describe_registries()["registries"][0]
    alias = _primary_alias(registry)

    name, _ = _create_repository(ctx, ecr)
    repo_path = f"{alias}/{name}"
    base = _registry_base(ctx, registry)
    tag = "always-pullable"

    config_bytes = json.dumps({"architecture": "amd64", "os": "linux", "repo": name}).encode()
    layer_bytes = b"sim2real-policy-cannot-hide-this-" + name.encode() + bytes(range(48))
    config_digest = _upload_blob(ecr, name, config_bytes)
    layer_digest = _upload_blob(ecr, name, layer_bytes)
    manifest_str = _build_manifest(
        config_digest, len(config_bytes), layer_digest, len(layer_bytes)
    )
    ecr.put_image(
        repositoryName=name,
        imageManifest=manifest_str,
        imageManifestMediaType=MANIFEST_MEDIA_TYPE,
        imageTag=tag,
    )

    # --- BASELINE: the anonymous pull works. This is the barrier for everything below. ------------
    (baseline_m_status, baseline_m_body), (baseline_b_status, baseline_b_body) = (
        _pull_manifest_and_blob(base, repo_path, tag, layer_digest, _PULL_BUDGET_S)
    )
    assert baseline_m_status == 200, (
        f"the baseline manifest pull answered {baseline_m_status!r} {baseline_m_body[:250]!r}"
    )
    assert baseline_m_body == manifest_str.encode(), f"{baseline_m_body[:250]!r}"
    assert baseline_b_status == 200, (
        f"the baseline blob pull answered {baseline_b_status!r} {baseline_b_body[:250]!r}"
    )
    assert baseline_b_body == layer_bytes, (
        f"the baseline blob came back as {len(baseline_b_body)} bytes, {len(layer_bytes)} pushed"
    )

    # --- break exactly one thing: a blanket Deny on the read action -------------------------------
    deny_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "sim2realDenyEveryone",
                "Effect": "Deny",
                "Principal": "*",
                "Action": ["ecr-public:BatchGetImage", "ecr-public:GetDownloadUrlForLayer"],
            }
        ],
    }
    set_resp = ecr.set_repository_policy(
        repositoryName=name, policyText=json.dumps(deny_policy)
    )
    ctx.on_cleanup(lambda: ecr.delete_repository_policy(repositoryName=name))
    assert set_resp["repositoryName"] == name, f"{set_resp!r}"

    stored = ecr.get_repository_policy(repositoryName=name)
    stored_doc = json.loads(stored["policyText"])
    assert stored_doc["Statement"][0]["Effect"] == "Deny", (
        f"the Deny was not stored as written: {stored_doc!r}"
    )
    assert stored_doc["Statement"][0]["Principal"] == "*", f"{stored_doc['Statement'][0]!r}"
    assert sorted(stored_doc["Statement"][0]["Action"]) == sorted(
        deny_policy["Statement"][0]["Action"]
    ), (
        f"the stored actions read {stored_doc['Statement'][0]['Action']!r}; the Deny must be stored "
        f"verbatim, otherwise the pull below is not being tested against it"
    )

    # --- the pull path is UNAFFECTED. This is the whole claim. -------------------------------------
    (after_m_status, after_m_body), (after_b_status, after_b_body) = _pull_manifest_and_blob(
        base, repo_path, tag, layer_digest, _PULL_BUDGET_S
    )
    assert after_m_status == 200, (
        f"a Deny repository policy made a PUBLIC repository's manifest unpullable: "
        f"{after_m_status!r} {after_m_body[:250]!r}"
    )
    assert after_m_body == manifest_str.encode(), (
        f"the manifest served after the Deny differs: {after_m_body[:250]!r}"
    )
    assert after_b_status == 200, (
        f"a Deny repository policy made a PUBLIC repository's layer unpullable: "
        f"{after_b_status!r} {after_b_body[:250]!r}"
    )
    assert after_b_body == layer_bytes, (
        f"pulled {len(after_b_body)} bytes after the Deny policy, {len(layer_bytes)} were pushed"
    )

    # --- the refusal: an explicit Resource member is invalid here ---------------------------------
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "sim2realWithResource",
                "Effect": "Allow",
                "Principal": "*",
                "Action": "ecr-public:BatchGetImage",
                "Resource": "*",
            }
        ],
    }
    resource_error = _error(
        lambda: ecr.set_repository_policy(
            repositoryName=name, policyText=json.dumps(resource_policy)
        )
    )
    assert resource_error["Code"] == "InvalidParameterException", (
        f"a repository policy carrying an explicit Resource member was answered {resource_error!r}"
    )
    expected = "Invalid parameter at 'PolicyText' failed to satisfy constraint: 'Invalid repository policy provided'"
    assert resource_error["Message"] == expected, (
        f"refusal message {resource_error['Message']!r} != {expected!r}"
    )

    # --- the effect is ABSENT: the Deny policy is still stored, byte for byte ----------------------
    still_stored = ecr.get_repository_policy(repositoryName=name)
    assert still_stored["policyText"] == stored["policyText"], (
        f"the refused SetRepositoryPolicy replaced the stored document: "
        f"{still_stored['policyText']!r}"
    )
    assert "sim2realWithResource" not in still_stored["policyText"], (
        f"the refused statement leaked into the stored policy: {still_stored['policyText']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
