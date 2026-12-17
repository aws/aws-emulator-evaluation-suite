"""eleventh-direct-upstream-rejected-while-ten-are-accepted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eleventh-direct-upstream-rejected-while-ten-are-accepted"
GROUP = "repository-configuration"
SERVICES = ["codeartifact"]

_TAG = [{"key": "sim2real", "value": CHECK}]
# A fixed API constant, identical in every account: the CodeArtifact quotas table lists
# "Direct upstreams per repository" at 10 with Adjustable "No", so it is not account posture.
_DIRECT_UPSTREAM_LIMIT = 10


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _delete_settled(undo) -> None:
    """Run a delete, waiting out the ConflictException a just-removed upstream link still causes.

    Not-found means already gone; any other error, or a conflict past the bounded retries, raises.
    """
    for attempt in range(8):
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 8))


def _over_limit(repo: str, count: int) -> tuple:
    """The refusal for naming ``count`` direct upstreams on ``repo``, past the fixed limit."""
    return (
        "ServiceQuotaExceededException",
        f"Failed to create/update repository '{repo}' with a list of {count} upstreams. "
        f"Cannot exceed limit of {_DIRECT_UPSTREAM_LIMIT} direct upstreams per repository.",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A repository takes at most 10 direct upstreams: 10 are kept in order, while an update or a
    create naming 11 is refused and leaves no trace.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-ca-ul-").lower()
    pool = [ctx.unique_name(f"sim2real-up{i:02d}-") for i in range(_DIRECT_UPSTREAM_LIMIT + 1)]
    hub = ctx.unique_name("sim2real-hub-")
    overfull = ctx.unique_name("sim2real-overfull-")

    ca.create_domain(domain=domain, tags=_TAG)
    ctx.on_cleanup(lambda: _delete_settled(lambda: ca.delete_domain(domain=domain)))

    # Created one at a time: eleven small repositories, never concurrently.
    for name in pool:
        ca.create_repository(domain=domain, repository=name, tags=_TAG)
        ctx.on_cleanup(
            lambda n=name: _delete_settled(lambda: ca.delete_repository(domain=domain, repository=n))
        )

    at_limit = pool[:_DIRECT_UPSTREAM_LIMIT]
    # Reverse order, so the kept order is the request's and not the creation order.
    wanted = list(reversed(at_limit))
    ca.create_repository(
        domain=domain,
        repository=hub,
        upstreams=[{"repositoryName": n} for n in wanted],
        tags=_TAG,
    )
    ctx.on_cleanup(
        lambda: _delete_settled(lambda: ca.delete_repository(domain=domain, repository=hub))
    )
    kept = [u["repositoryName"] for u in
            ca.describe_repository(domain=domain, repository=hub)["repository"]["upstreams"]]
    assert kept == wanted, f"a repository created with 10 upstreams lists {kept!r}, expected {wanted!r}"

    one_over = wanted + [pool[_DIRECT_UPSTREAM_LIMIT]]
    refused = _refusal(
        lambda: ca.update_repository(
            domain=domain, repository=hub, upstreams=[{"repositoryName": n} for n in one_over]
        )
    )
    expected = _over_limit(hub, len(one_over))
    assert refused == expected, f"updating to 11 upstreams gave {refused!r}, expected {expected!r}"
    after = [u["repositoryName"] for u in
             ca.describe_repository(domain=domain, repository=hub)["repository"]["upstreams"]]
    assert after == wanted, f"after the refused update the repository lists {after!r}"

    # Registered before the call, so a target that wrongly accepts it still cleans up.
    ctx.on_cleanup(
        lambda: _delete_settled(lambda: ca.delete_repository(domain=domain, repository=overfull))
    )
    refused_create = _refusal(
        lambda: ca.create_repository(
            domain=domain,
            repository=overfull,
            upstreams=[{"repositoryName": n} for n in one_over],
            tags=_TAG,
        )
    )
    expected_create = _over_limit(overfull, len(one_over))
    assert refused_create == expected_create, (
        f"creating with 11 upstreams gave {refused_create!r}, expected {expected_create!r}"
    )
    absent = _refusal(lambda: ca.describe_repository(domain=domain, repository=overfull))
    expected_absent = (
        "ResourceNotFoundException",
        f"Repository not found. Repository '{overfull}' in domain '{domain}' owned by account "
        f"'{ctx.account}' does not exist.",
    )
    assert absent == expected_absent, f"the refused create left the repository readable: {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
