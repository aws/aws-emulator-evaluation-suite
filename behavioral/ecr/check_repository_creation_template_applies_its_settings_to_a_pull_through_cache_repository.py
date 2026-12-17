"""repository-creation-template-applies-its-settings-to-a-pull-through-cache-repository."""
from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

# A repository ECR auto-creates during a pull-through-cache pull under a prefix matching a
# RepositoryCreationTemplate gets the template's imageTagMutability, lifecyclePolicy and
# repositoryPolicy; one under an un-templated prefix gets the defaults (MUTABLE, no lifecycle policy,
# no repository policy). IMMUTABLE is not retroactive to the tag ECR wrote while populating the
# cache: the first explicit overwrite is accepted, a second is refused with
# ImageTagAlreadyExistsException. On a MUTABLE cache-origin tag PutImage is accepted but
# BatchGetImage keeps serving ECR's cached upstream manifest, as ECR keeps refreshing that tag.


OCI_INDEX = "application/vnd.oci.image.index.v1+json"
DOCKER_MANIFEST_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"
DOCKER_V2 = "application/vnd.docker.distribution.manifest.v2+json"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
ACCEPT_ANY_MANIFEST = ", ".join((OCI_INDEX, DOCKER_MANIFEST_LIST, OCI_MANIFEST, DOCKER_V2))

UPSTREAM_REPO = "docker/library/alpine"
UPSTREAM_TAG = "3.20"


def _client_error(fn):
    """Return the botocore Error dict. An unexpected SUCCESS raises: an emulator ACCEPTING what
    real AWS refuses is the strongest signal available and must never be reported as a mere
    code mismatch."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response.get("Error", {})
    raise AssertionError(f"real AWS refuses this call, but it SUCCEEDED and returned {result!r}")


_SUCCEEDED = object()


def _error_code(fn):
    """For teardown / presence probes only: the error code, or the _SUCCEEDED sentinel (which no
    error code can equal) when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code")
    return _SUCCEEDED


def _poll_until(probe, predicate, *, timeout_s, interval_s, description):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not observed within {timeout_s}s; last saw {last!r}")


def _poll_tag_digest(ecr, repo_name, tag, expected_digest, *, timeout_s=30, interval_s=2.0):
    """BatchGetImage lags a PutImage by a beat when a tag is written twice in quick succession
    (on real AWS a bare batch_get_image right after the second of two rapid PutImage
    calls returned the FIRST write's digest, not the second's). This is genuine eventual
    consistency on the read side, not a fresh mutation to wait out, so it gets a bounded retry
    rather than a widened assertion."""

    def _probe():
        result = ecr.batch_get_image(repositoryName=repo_name, imageIds=[{"imageTag": tag}])
        if result.get("failures") or not result.get("images"):
            return None
        return result["images"][0]["imageId"]["imageDigest"]

    return _poll_until(
        _probe,
        lambda digest: digest == expected_digest,
        timeout_s=timeout_s,
        interval_s=interval_s,
        description=f"BatchGetImage on {repo_name!r} tag {tag!r} converging to {expected_digest!r}",
    )


def _confirm_tag_pinned(ecr, repo_name, tag, expected_digest, *, checks=3, interval_s=3.0):
    """Freeze detector: N consecutive independent reads, spaced apart, must all still
    return expected_digest. Used where the write side looks like it succeeded (PutImage echoes
    the pushed digest) but the read side never moves -- on real AWS a MUTABLE
    pull-through-cache repository's cache-origin tag held its ORIGINAL digest through 45
    consecutive BatchGetImage calls (90s at a 2s interval) after an "accepted" PutImage aimed a
    different manifest at it. That is a stable policy, not a slow write to wait out."""
    for _ in range(checks):
        time.sleep(interval_s)
        seen = ecr.batch_get_image(repositoryName=repo_name, imageIds=[{"imageTag": tag}])
        digest = seen["images"][0]["imageId"]["imageDigest"]
        assert digest == expected_digest, (
            f"tag {tag!r} in {repo_name!r} resolved to {digest!r} on a freeze-detector read, "
            f"expected it to still be pinned to {expected_digest!r}"
        )


def _delete_repo_verified(ecr, name, timeout_s=60):
    """force=True: an auto-created cache repository holds images. Then prove it is gone, so a
    silent leak surfaces as a teardown failure rather than as a growing account."""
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


def _drop_rule(ecr, prefix):
    code = _error_code(lambda: ecr.delete_pull_through_cache_rule(ecrRepositoryPrefix=prefix))
    if code is not _SUCCEEDED and code != "PullThroughCacheRuleNotFoundException":
        print(f"LEAK: delete_pull_through_cache_rule({prefix}) failed with {code!r}")
        raise AssertionError(f"could not delete pull-through cache rule {prefix}: {code!r}")


def _drop_template(ecr, prefix):
    code = _error_code(lambda: ecr.delete_repository_creation_template(prefix=prefix))
    if code is not _SUCCEEDED and code != "TemplateNotFoundException":
        print(f"LEAK: delete_repository_creation_template({prefix}) failed with {code!r}")
        raise AssertionError(f"could not delete repository creation template {prefix}: {code!r}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _http(method, url, headers=None, data=None):
    """Raw HTTP; returns (status, lowercased-headers, body). 3xx/4xx/5xx are returned, not raised.
    Redirects are NOT followed: ECR answers a blob GET with a 307 to a presigned S3 URL and urllib
    would forward the Authorization header, which S3 rejects."""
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


def _sha256_digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _upload_blob(ecr, repo_name, data):
    digest = _sha256_digest(data)
    upload_id = ecr.initiate_layer_upload(repositoryName=repo_name)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo_name,
        uploadId=upload_id,
        partFirstByte=0,
        partLastByte=len(data) - 1,
        layerPartBlob=data,
    )
    done = ecr.complete_layer_upload(
        repositoryName=repo_name, uploadId=upload_id, layerDigests=[digest]
    )
    assert done["layerDigest"] == digest, (
        f"CompleteLayerUpload committed {done.get('layerDigest')!r} for bytes hashing to {digest!r}"
    )
    return digest, len(data)


def _build_local_manifest(ecr, repo_name, *, seed):
    """A docker-free rival image: upload a layer + config blob, return (manifest_json, digest).
    Seeded per repository so each repository gets a distinct digest."""
    layer = b"sim2real-rct-rival-layer-" + seed
    layer_digest, layer_size = _upload_blob(ecr, repo_name, layer)
    config = json.dumps(
        {
            "architecture": "amd64",
            "os": "linux",
            "config": {},
            "history": [],
            "rootfs": {"type": "layers", "diff_ids": [layer_digest]},
        },
        sort_keys=True,
    ).encode()
    config_digest, config_size = _upload_blob(ecr, repo_name, config)
    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": DOCKER_V2,
            "config": {
                "mediaType": "application/vnd.docker.container.image.v1+json",
                "size": config_size,
                "digest": config_digest,
            },
            "layers": [
                {
                    "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": layer_size,
                    "digest": layer_digest,
                }
            ],
        },
        sort_keys=True,
    )
    return manifest, _sha256_digest(manifest.encode())


def _registry_host(ctx):
    """The target's registry base URL: GetAuthorizationToken's proxyEndpoint, on the target."""
    data = ctx.client("ecr").get_authorization_token()["authorizationData"][0]
    return ctx.endpoint_url(data["proxyEndpoint"].rstrip("/"))


def _basic_auth(ecr):
    """authorizationToken is already base64('AWS:<password>'), so it is the Basic credential
    verbatim."""
    data = ecr.get_authorization_token()["authorizationData"][0]
    return {"Authorization": f"Basic {data['authorizationToken']}"}


def _first_pull(registry, cached_repo, auth, *, timeout_s=120):
    """Trigger the cache population by asking the distribution endpoint for the upstream tag.
    The first pull is a real upstream fetch, so a 404/5xx while ECR is still fetching is expected;
    this is a bounded retry with a deadline that RAISES, never a sleep."""
    url = f"{registry}/v2/{cached_repo}/manifests/{UPSTREAM_TAG}"
    headers = {**auth, "Accept": ACCEPT_ANY_MANIFEST}
    deadline = time.monotonic() + timeout_s
    status, body = None, b""
    while time.monotonic() < deadline:
        status, _headers, body = _http("GET", url, headers)
        if status == 200:
            return body
        time.sleep(3.0)
    raise AssertionError(
        f"the pull-through cache never served public.ecr.aws/{UPSTREAM_REPO}:{UPSTREAM_TAG} at "
        f"{url} within {timeout_s}s; last status {status!r} body {body[:300]!r}"
    )


CHECK = "repository-creation-template-applies-its-settings-to-a-pull-through-cache-repository"
GROUP = "repository-creation-template"
SERVICES = ["ecr"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A RepositoryCreationTemplate configures the repository ECR auto-creates during a pull-through-cache
    pull (tag mutability, lifecycle policy, repository policy), while an un-templated prefix in the
    same run gets the ECR defaults, so the difference can only come from the template."""
    ecr = ctx.client("ecr")
    registry = _registry_host(ctx)
    auth = _basic_auth(ecr)

    # ecrRepositoryPrefix is capped at 30 characters, so keep the unique suffix short.
    templated_prefix = ctx.unique_name("rct-t-")
    bare_prefix = ctx.unique_name("rct-b-")
    assert len(templated_prefix) <= 30 and len(bare_prefix) <= 30, (
        f"prefixes must fit ECR's 30-char ecrRepositoryPrefix cap, got "
        f"{templated_prefix!r} ({len(templated_prefix)}) and {bare_prefix!r} ({len(bare_prefix)})"
    )
    account = ctx.client("sts").get_caller_identity()["Account"]

    # A lifecycle policy long enough for ECR's >=100-char lifecyclePolicyText floor.
    lifecycle_doc = {
        "rules": [
            {
                "rulePriority": 1,
                "description": (
                    "sim2real repository-creation-template probe: retain only the newest image "
                    "in any repository ECR creates from this template"
                ),
                "selection": {
                    "tagStatus": "any",
                    "countType": "imageCountMoreThan",
                    "countNumber": 1,
                },
                "action": {"type": "expire"},
            }
        ]
    }
    lifecycle_text = json.dumps(lifecycle_doc)
    assert len(lifecycle_text) >= 100, (
        f"lifecyclePolicyText must be >=100 chars for ECR to accept it, got {len(lifecycle_text)}"
    )
    policy_sid = "Sim2realTemplateAppliedPullPolicy"
    repository_policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": policy_sid,
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
            }
        ],
    }
    repository_policy_text = json.dumps(repository_policy_doc)

    created = ecr.create_repository_creation_template(
        prefix=templated_prefix,
        description="sim2real: prove a repository creation template is applied, not just stored",
        appliedFor=["PULL_THROUGH_CACHE"],
        imageTagMutability="IMMUTABLE",
        lifecyclePolicy=lifecycle_text,
        repositoryPolicy=repository_policy_text,
    )
    ctx.on_cleanup(lambda: _drop_template(ecr, templated_prefix))
    template = created["repositoryCreationTemplate"]
    assert template["imageTagMutability"] == "IMMUTABLE", (
        f"CreateRepositoryCreationTemplate echoed imageTagMutability "
        f"{template.get('imageTagMutability')!r}, expected 'IMMUTABLE'; the template is not even "
        f"stored, so nothing downstream can be evidence"
    )
    assert template["appliedFor"] == ["PULL_THROUGH_CACHE"], (
        f"template appliedFor is {template.get('appliedFor')!r}, expected ['PULL_THROUGH_CACHE']"
    )

    for prefix in (templated_prefix, bare_prefix):
        rule = ecr.create_pull_through_cache_rule(
            ecrRepositoryPrefix=prefix,
            upstreamRegistryUrl="public.ecr.aws",
            upstreamRegistry="ecr-public",
        )
        ctx.on_cleanup(lambda _p=prefix: _drop_rule(ecr, _p))
        assert rule["ecrRepositoryPrefix"] == prefix, (
            f"CreatePullThroughCacheRule echoed prefix {rule.get('ecrRepositoryPrefix')!r}, "
            f"expected {prefix!r}"
        )

    templated_repo = f"{templated_prefix}/{UPSTREAM_REPO}"
    bare_repo = f"{bare_prefix}/{UPSTREAM_REPO}"
    ctx.on_cleanup(lambda: _delete_repo_verified(ecr, templated_repo))
    ctx.on_cleanup(lambda: _delete_repo_verified(ecr, bare_repo))

    # Both pulls go through the same upstream, the same registry host and the same credentials.
    templated_index = _first_pull(registry, templated_repo, auth)
    bare_index = _first_pull(registry, bare_repo, auth)
    assert templated_index == bare_index, (
        f"the two cache prefixes served different bytes for the SAME upstream tag "
        f"public.ecr.aws/{UPSTREAM_REPO}:{UPSTREAM_TAG}; the control group is not comparable "
        f"({len(templated_index)} vs {len(bare_index)} bytes)"
    )

    # Independent read at the destination, through a different operation than the one that caused
    # the creation (a /v2/ manifest GET): the repositories ECR created on our behalf.
    def _describe_both():
        """DescribeRepositories 404s the whole call while either repository is still appearing,
        so the probe reports {} and the bounded retry keeps waiting."""
        try:
            listed = ecr.describe_repositories(
                repositoryNames=[templated_repo, bare_repo]
            )["repositories"]
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "RepositoryNotFoundException":
                return {}
            raise
        return {r["repositoryName"]: r for r in listed}

    both = _poll_until(
        _describe_both,
        lambda seen: {templated_repo, bare_repo} <= set(seen),
        timeout_s=60,
        interval_s=3.0,
        description=(
            f"DescribeRepositories listing both cache-created repositories "
            f"{templated_repo!r} and {bare_repo!r}"
        ),
    )

    templated_desc = both[templated_repo]
    bare_desc = both[bare_repo]

    # 1. imageTagMutability came from the template, and the control proves the default differs.
    assert templated_desc["imageTagMutability"] == "IMMUTABLE", (
        f"the cache-created repository {templated_repo!r} reports imageTagMutability "
        f"{templated_desc.get('imageTagMutability')!r}; the matching template authored "
        f"'IMMUTABLE', so the template was stored but not applied"
    )
    assert bare_desc["imageTagMutability"] == "MUTABLE", (
        f"the UN-templated control repository {bare_repo!r} reports imageTagMutability "
        f"{bare_desc.get('imageTagMutability')!r}, expected the ECR default 'MUTABLE'; if the "
        f"default is already IMMUTABLE then the templated repository proves nothing"
    )

    # 2. The lifecycle policy came from the template, parsed rather than string-compared.
    templated_lifecycle = json.loads(
        ecr.get_lifecycle_policy(repositoryName=templated_repo)["lifecyclePolicyText"]
    )
    assert templated_lifecycle == lifecycle_doc, (
        f"GetLifecyclePolicy on {templated_repo!r} returned {templated_lifecycle!r}, expected the "
        f"template's document {lifecycle_doc!r}"
    )
    bare_lifecycle_error = _client_error(
        lambda: ecr.get_lifecycle_policy(repositoryName=bare_repo)
    )
    assert bare_lifecycle_error.get("Code") == "LifecyclePolicyNotFoundException", (
        f"GetLifecyclePolicy on the UN-templated control {bare_repo!r} returned "
        f"{bare_lifecycle_error!r}, expected LifecyclePolicyNotFoundException; a target that "
        f"attaches a lifecycle policy to every cache repository would otherwise pass leg 2"
    )
    assert bare_lifecycle_error.get("Message") == (
        f"Lifecycle policy does not exist for the repository with name '{bare_repo}' in the "
        f"registry with id '{account}'"
    ), f"GetLifecyclePolicy on {bare_repo!r} was refused with {bare_lifecycle_error!r}"

    # 3. The repository policy came from the template too.
    templated_policy = json.loads(
        ecr.get_repository_policy(repositoryName=templated_repo)["policyText"]
    )
    assert [s.get("Sid") for s in templated_policy["Statement"]] == [policy_sid], (
        f"GetRepositoryPolicy on {templated_repo!r} returned statements "
        f"{[s.get('Sid') for s in templated_policy.get('Statement', [])]!r}, expected exactly "
        f"[{policy_sid!r}] from the template"
    )
    assert sorted(templated_policy["Statement"][0]["Action"]) == [
        "ecr:BatchGetImage",
        "ecr:GetDownloadUrlForLayer",
    ], (
        f"the applied repository policy grants "
        f"{templated_policy['Statement'][0].get('Action')!r}, expected exactly the two actions "
        f"the template authored"
    )
    bare_policy_error = _client_error(
        lambda: ecr.get_repository_policy(repositoryName=bare_repo)
    )
    assert bare_policy_error.get("Code") == "RepositoryPolicyNotFoundException", (
        f"GetRepositoryPolicy on the UN-templated control {bare_repo!r} returned "
        f"{bare_policy_error!r}, expected RepositoryPolicyNotFoundException"
    )
    assert bare_policy_error.get("Message") == (
        f"Repository policy does not exist for the repository with name '{bare_repo}' in the "
        f"registry with id '{account}'"
    ), f"GetRepositoryPolicy on {bare_repo!r} was refused with {bare_policy_error!r}"

    # 4. Consequence, not configuration. The cached tag exists in BOTH repositories, written by
    #    ECR's own pull-through-cache sync, not by a customer. On real AWS: IMMUTABLE does not
    #    protect that cache-origin write -- a first explicit PutImage aimed at the same tag with a
    #    DIFFERENT manifest (locally built, so its digest cannot collide with the cached one) is
    #    ACCEPTED in the templated repository despite imageTagMutability reading "IMMUTABLE". Only a
    #    SECOND explicit overwrite of that now customer-owned tag is refused. The un-templated
    #    MUTABLE control has no such exemption at either step. An identical re-push would prove
    #    nothing regardless -- ECR accepts that in a MUTABLE repository too.
    cached_before = ecr.batch_get_image(
        repositoryName=templated_repo, imageIds=[{"imageTag": UPSTREAM_TAG}]
    )
    assert cached_before.get("failures", []) == [], (
        f"BatchGetImage could not read the cached image back from {templated_repo!r}: "
        f"{cached_before.get('failures')!r}"
    )
    cached_digest = cached_before["images"][0]["imageId"]["imageDigest"]

    rival_manifests = {}
    for repo_name in (templated_repo, bare_repo):
        rival_manifests[repo_name] = _build_local_manifest(ecr, repo_name, seed=repo_name.encode())
    templated_rival, templated_rival_digest = rival_manifests[templated_repo]
    bare_rival, bare_rival_digest = rival_manifests[bare_repo]
    assert templated_rival_digest != cached_digest, (
        f"the locally built rival manifest hashes to the cached digest {cached_digest!r}; the tag "
        f"move would not be a move"
    )

    # 4a. First explicit overwrite of the cache-origin tag in the IMMUTABLE templated repository:
    #     accepted. This is the leg that refutes the naive reading of "the field says IMMUTABLE".
    first_move = ecr.put_image(
        repositoryName=templated_repo,
        imageManifest=templated_rival,
        imageManifestMediaType=DOCKER_V2,
        imageTag=UPSTREAM_TAG,
    )
    assert first_move["image"]["imageId"]["imageDigest"] == templated_rival_digest, (
        f"the first explicit PutImage against the cache-populated tag {UPSTREAM_TAG!r} in the "
        f"IMMUTABLE templated repository {templated_repo!r} minted "
        f"{first_move['image']['imageId']['imageDigest']!r}, expected the pushed content digest "
        f"{templated_rival_digest!r}; real AWS accepts this move because the tag being replaced "
        f"was written by ECR's own pull-through-cache sync, not by a customer"
    )
    _poll_tag_digest(ecr, templated_repo, UPSTREAM_TAG, templated_rival_digest)

    # 4b. Second explicit overwrite of the SAME tag, now customer-owned since 4a: refused. The
    #     positive control that IMMUTABLE enforcement is live in this exact repository, not simply
    #     disabled -- it just does not apply retroactively to what ECR wrote on the caller's behalf.
    templated_rival_2, templated_rival_2_digest = _build_local_manifest(
        ecr, templated_repo, seed=templated_repo.encode() + b"-2"
    )
    assert templated_rival_2_digest not in (cached_digest, templated_rival_digest), (
        f"the second locally built rival manifest collided with an earlier digest "
        f"({templated_rival_2_digest!r}); the second move would not be a move"
    )
    second_move_error = _client_error(
        lambda: ecr.put_image(
            repositoryName=templated_repo,
            imageManifest=templated_rival_2,
            imageManifestMediaType=DOCKER_V2,
            imageTag=UPSTREAM_TAG,
        )
    )
    assert second_move_error.get("Code") == "ImageTagAlreadyExistsException", (
        f"a SECOND explicit PutImage against tag {UPSTREAM_TAG!r} in {templated_repo!r} -- now "
        f"customer-owned after 4a -- returned {second_move_error!r}, expected "
        f"ImageTagAlreadyExistsException; if this is not refused, IMMUTABLE never engages at all "
        f"in this repository and 4a proves nothing"
    )
    assert second_move_error.get("Message") == (
        f"The image tag '{UPSTREAM_TAG}' already exists in the '{templated_repo}' repository and "
        f"cannot be overwritten because the tag is immutable."
    ), f"the second PutImage was refused with {second_move_error!r}"
    _poll_tag_digest(ecr, templated_repo, UPSTREAM_TAG, templated_rival_digest)

    # Twin control on identical wiring, and the opposite outcome from 4a -- not the same outcome.
    # The templated repository's IMMUTABLE setting disables ECR's own pull-through-cache refresh
    # of the tag (AWS: "Turning on image tag immutability for repositories using a pull through
    # cache rule will prevent Amazon ECR from updating images using the same tag"), which is
    # exactly why 4a's explicit customer write was free to take hold. This un-templated MUTABLE
    # repository has that refresh mechanism ENABLED, and it wins: PutImage against the
    # cache-origin tag is ACCEPTED and echoes the pushed digest, but BatchGetImage never resolves
    # to it -- confirmed against 90s / 45 consecutive reads. A target that lets an explicit push
    # permanently override a MUTABLE cache tag diverges from real AWS here, symmetrically with how
    # a target that never lets 4a's push through diverges on the templated side.
    bare_cached_before = ecr.batch_get_image(
        repositoryName=bare_repo, imageIds=[{"imageTag": UPSTREAM_TAG}]
    )
    assert bare_cached_before.get("failures", []) == [], (
        f"BatchGetImage could not read the cached image back from {bare_repo!r}: "
        f"{bare_cached_before.get('failures')!r}"
    )
    bare_cached_digest = bare_cached_before["images"][0]["imageId"]["imageDigest"]

    moved = ecr.put_image(
        repositoryName=bare_repo,
        imageManifest=bare_rival,
        imageManifestMediaType=DOCKER_V2,
        imageTag=UPSTREAM_TAG,
    )
    assert moved["image"]["imageId"]["imageDigest"] == bare_rival_digest, (
        f"PutImage into the MUTABLE control repository was refused or minted the wrong digest "
        f"{moved['image']['imageId']['imageDigest']!r}, expected the pushed content digest "
        f"{bare_rival_digest!r}; the call itself must still be ACCEPTED for this to be a "
        f"meaningful twin control"
    )
    _confirm_tag_pinned(ecr, bare_repo, UPSTREAM_TAG, bare_cached_digest)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
