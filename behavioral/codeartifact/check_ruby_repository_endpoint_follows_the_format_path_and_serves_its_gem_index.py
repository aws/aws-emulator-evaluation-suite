"""ruby-repository-endpoint-follows-the-format-path-and-serves-its-gem-index."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ruby-repository-endpoint-follows-the-format-path-and-serves-its-gem-index"
GROUP = "repository-endpoint"
SERVICES = ["codeartifact"]


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _guarded(undo, *not_found):
    """Cleanup running ``undo``; only the listed not-found codes are swallowed."""

    def invoke() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return invoke


def _retire_domain(ca, domain, budget_s=120.0):
    """DeleteDomain; a ConflictException while repository deletes settle is waited out."""
    limit = time.monotonic() + budget_s
    nap = 1.0
    tries = 0
    while True:
        tries += 1
        try:
            ca.delete_domain(domain=domain)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or tries >= 10 or time.monotonic() >= limit:
                raise
        time.sleep(nap)
        nap = min(nap * 2, 16.0)


def _fetch(ctx, url, token=None):
    """GET ``url`` on the target; (status, body bytes). An HTTP error status is returned."""
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    request = urllib.request.Request(ctx.endpoint_url(url), headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=60,
                                    context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetRepositoryEndpoint for ruby returns the repository's host under the /ruby/<repo>/ path,
    and that URL is a live gem index for a bearer token while refusing an unauthenticated read.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/configure-use-rubygems-bundler.html
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-rbep-").lower()
    repo = ctx.unique_name("sim2real-rbep-gems-")

    ca.create_domain(domain=domain, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(lambda: _retire_domain(ca, domain))
    ca.create_repository(domain=domain, repository=repo, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_guarded(lambda: ca.delete_repository(domain=domain, repository=repo),
                            "ResourceNotFoundException"))

    ruby = ca.get_repository_endpoint(domain=domain, repository=repo,
                                      format="ruby")["repositoryEndpoint"]
    npm = ca.get_repository_endpoint(domain=domain, repository=repo,
                                     format="npm")["repositoryEndpoint"]
    parts = urlsplit(ruby)
    assert parts.scheme == "https" and parts.path == f"/ruby/{repo}/", (
        f"the ruby endpoint is {ruby!r}, expected an https URL with path /ruby/{repo}/"
    )
    assert parts.hostname.split(".")[0] == f"{domain}-{ctx.account}", (
        f"the ruby endpoint host is {parts.hostname!r}, expected it to start with the "
        "domain name and owner account"
    )
    assert ruby == npm.replace(f"/npm/{repo}/", f"/ruby/{repo}/"), (
        f"the ruby endpoint {ruby!r} differs from the npm endpoint {npm!r} beyond the format"
    )

    token = ca.get_authorization_token(domain=domain)["authorizationToken"]
    index = ruby + "versions"
    status, body = _fetch(ctx, index, token)
    # An empty repository's compact index holds only its separator line.
    assert (status, body) == (200, b"---\n"), (
        f"GET of the gem index with a token answered {status!r}: {body[:300]!r}, "
        "expected 200 with an empty compact index"
    )

    status_anon, body_anon = _fetch(ctx, index)
    detail = ("Unauthenticated: request did not include an Authorization header. "
              "Please provide your credentials.")
    assert status_anon == 401, (
        f"GET of the gem index with no Authorization answered {status_anon!r}: "
        f"{body_anon[:300]!r}"
    )
    errors = json.loads(body_anon)["errors"]
    assert errors == [{"detail": detail}], (
        f"the unauthenticated gem index read reported {errors!r}, expected [{{'detail': {detail!r}}}]"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
