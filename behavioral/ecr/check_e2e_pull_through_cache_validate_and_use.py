"""e2e-pull-through-cache-validate-and-use."""
from __future__ import annotations

import base64
import json
import time
import urllib.error
import urllib.request

from behavioral_harness import tags

CHECK = "e2e-pull-through-cache-validate-and-use"
GROUP = "e2e"
SERVICES = ["ecr"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A pull-through cache rule for ECR Public validates, and a manifest GET through it creates
    a cached repository that lists the latest tag; UpdatePullThroughCacheRule on a Docker Hub
    rule moves credentialArn to the second secret, as DescribePullThroughCacheRules confirms."""
    ecr = ctx.client("ecr")
    secretsmanager = ctx.client("secretsmanager")

    prefix = _sanitize_prefix(ctx.unique_name("ecrpub"))
    ecr.create_pull_through_cache_rule(
        ecrRepositoryPrefix=prefix,
        upstreamRegistryUrl="public.ecr.aws",
        upstreamRegistry="ecr-public",
    )
    cache_repo_name = f"{prefix}/amazonlinux/amazonlinux"

    def _cleanup_rule():
        try:
            ecr.delete_pull_through_cache_rule(ecrRepositoryPrefix=prefix)
        except ecr.exceptions.PullThroughCacheRuleNotFoundException:
            pass

    ctx.on_cleanup(_cleanup_rule)

    def _cleanup_cached_repo():
        try:
            ecr.delete_repository(repositoryName=cache_repo_name, force=True)
        except ecr.exceptions.RepositoryNotFoundException:
            pass

    ctx.on_cleanup(_cleanup_cached_repo)

    validation = ecr.validate_pull_through_cache_rule(ecrRepositoryPrefix=prefix)
    assert validation["isValid"] is True

    _trigger_upstream_manifest_pull(ctx, ecr, cache_repo_name, "latest", timeout_s=90.0)

    image_ids = _poll_until(
        lambda: ecr.list_images(repositoryName=cache_repo_name).get("imageIds", []),
        lambda ids: len(ids) > 0,
        timeout_s=60.0,
        interval_s=3.0,
    )
    assert any(i.get("imageTag") == "latest" for i in image_ids)
    digest = next(i["imageDigest"] for i in image_ids if "imageDigest" in i)

    referrers_response = ecr.list_image_referrers(
        repositoryName=cache_repo_name, subjectId={"imageDigest": digest}
    )
    assert isinstance(referrers_response["referrers"], list)

    # --- second rule: an authenticated upstream (Docker Hub), to exercise
    # UpdatePullThroughCacheRule rotating real credentials. ecr-public has no
    # authentication concept, so ECR rejects a credentialArn update against it
    # (InvalidParameterException) -- an authenticated upstream is required for that op.
    auth_prefix = _sanitize_prefix(ctx.unique_name("dockerhub"))

    secret_name_1 = f"ecr-pullthroughcache/{ctx.unique_name('sim2real-ptc-a-')}"
    secret_arn_1 = secretsmanager.create_secret(
        Name=secret_name_1,
        SecretString=json.dumps({"username": "placeholder-1", "password": "placeholder-1"}),
    )["ARN"]
    ctx.on_cleanup(
        lambda: secretsmanager.delete_secret(
            SecretId=secret_arn_1, ForceDeleteWithoutRecovery=True
        )
    )

    ecr.create_pull_through_cache_rule(
        ecrRepositoryPrefix=auth_prefix,
        upstreamRegistryUrl="registry-1.docker.io",
        upstreamRegistry="docker-hub",
        credentialArn=secret_arn_1,
    )

    def _cleanup_auth_rule():
        try:
            ecr.delete_pull_through_cache_rule(ecrRepositoryPrefix=auth_prefix)
        except ecr.exceptions.PullThroughCacheRuleNotFoundException:
            pass

    ctx.on_cleanup(_cleanup_auth_rule)

    secret_name_2 = f"ecr-pullthroughcache/{ctx.unique_name('sim2real-ptc-b-')}"
    secret_arn_2 = secretsmanager.create_secret(
        Name=secret_name_2,
        SecretString=json.dumps({"username": "placeholder-2", "password": "placeholder-2"}),
    )["ARN"]
    ctx.on_cleanup(
        lambda: secretsmanager.delete_secret(
            SecretId=secret_arn_2, ForceDeleteWithoutRecovery=True
        )
    )

    updated = ecr.update_pull_through_cache_rule(
        ecrRepositoryPrefix=auth_prefix, credentialArn=secret_arn_2
    )
    assert updated["credentialArn"] == secret_arn_2
    assert updated["credentialArn"] != secret_arn_1

    described = ecr.describe_pull_through_cache_rules(
        ecrRepositoryPrefixes=[auth_prefix]
    )["pullThroughCacheRules"][0]
    assert described["credentialArn"] == secret_arn_2


def _sanitize_prefix(name: str) -> str:
    cleaned = "".join(c for c in name.lower() if c.isalnum())
    cleaned = cleaned[:28] or "ptc"
    return cleaned


def _trigger_upstream_manifest_pull(ctx, ecr, repo_path: str, tag: str, timeout_s: float = 90.0) -> None:
    auth_data = ecr.get_authorization_token()["authorizationData"][0]
    proxy_endpoint = auth_data["proxyEndpoint"]
    decoded = base64.b64decode(auth_data["authorizationToken"]).decode("utf-8")
    _, password = decoded.split(":", 1)
    basic = base64.b64encode(f"AWS:{password}".encode("utf-8")).decode("utf-8")
    accept = ", ".join(
        [
            "application/vnd.docker.distribution.manifest.v2+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.oci.image.index.v1+json",
        ]
    )
    url = f"{ctx.endpoint_url(proxy_endpoint)}/v2/{repo_path}/manifests/{tag}"
    deadline = time.monotonic() + timeout_s
    last_error = None
    server_errors = 0
    while time.monotonic() < deadline:
        req = urllib.request.Request(
            url, headers={"Authorization": f"Basic {basic}", "Accept": accept}
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                if resp.status == 200:
                    return
        except urllib.error.HTTPError as err:
            last_error = err
            if err.code >= 500:
                server_errors += 1
                if server_errors >= 10:
                    raise AssertionError(
                        f"registry answered {err.code} to {server_errors} manifest pulls of "
                        f"{repo_path}:{tag}"
                    ) from err
            if err.code not in (404, 429, 500, 502, 503):
                raise
        except urllib.error.URLError as err:
            last_error = err
        time.sleep(3)
    raise AssertionError(f"pull-through cache manifest fetch never succeeded: {last_error}")


def _poll_until(probe, predicate, *, timeout_s: float = 60.0, interval_s: float = 2.0):
    deadline = time.monotonic() + timeout_s
    value = probe()
    while not predicate(value):
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"condition never satisfied within {timeout_s}s, last value={value!r}"
            )
        time.sleep(interval_s)
        value = probe()
    return value


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
