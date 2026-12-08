"""repository-listing-by-prefix-tracks-create-and-delete."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'repository-listing-by-prefix-tracks-create-and-delete'
GROUP = 'repositories'
SERVICES = ['codeartifact']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(ca, prefix):
    """Every repository ListRepositories returns for ``prefix``, one per page to walk the token."""
    rows = []
    token = None
    while True:
        kw = {"repositoryPrefix": prefix, "maxResults": 1}
        if token:
            kw["nextToken"] = token
        page = ca.list_repositories(**kw)
        rows.extend(page["repositories"])
        token = page.get("nextToken")
        if not token:
            return rows


def _until(ca, prefix, want, budget_s):
    """Poll the prefix listing until its names equal ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        rows = _listed(ca, prefix)
        if {r["name"] for r in rows} == want:
            return rows
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListRepositories({prefix!r}) never settled on {sorted(want)!r}; "
                f"last names {sorted(r['name'] for r in rows)!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListRepositories filtered by a name prefix lists exactly the repositories carrying it, each
    summary naming its domain, owner, ARN and description, and drops a repository once deleted.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-repolist-")
    prefix = ctx.unique_name("sim2real-rl")
    outsider = ctx.unique_name("sim2real-other-")
    wanted = {f"{prefix}-north": "North mirror", f"{prefix}-south": "South mirror"}

    ca.create_domain(domain=domain, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException"))

    for name, description in [*wanted.items(), (outsider, "Unrelated")]:
        made = ca.create_repository(domain=domain, repository=name, description=description,
                                    tags=[{"key": "sim2real", "value": CHECK}])["repository"]
        ctx.on_cleanup(_teardown(lambda n=name: ca.delete_repository(domain=domain, repository=n),
                                 "ResourceNotFoundException"))
        arn = (rf"^arn:aws:codeartifact:{re.escape(ctx.region)}:{ctx.account}:"
               rf"repository/{re.escape(domain)}/{re.escape(name)}$")
        assert re.match(arn, made["arn"]), f"CreateRepository ARN shape: {made['arn']!r}"

    budget = max(30.0, min(120.0, ctx.time_left() / 4))
    rows = _until(ca, prefix, set(wanted), budget)
    for row in rows:
        fields = {k: row.get(k) for k in ("domainName", "domainOwner", "administratorAccount",
                                          "description")}
        assert fields == {"domainName": domain, "domainOwner": ctx.account,
                          "administratorAccount": ctx.account,
                          "description": wanted[row["name"]]}, (
            f"summary of {row['name']!r} was {fields!r}"
        )
        arn = (rf"^arn:aws:codeartifact:{re.escape(ctx.region)}:{ctx.account}:"
               rf"repository/{re.escape(domain)}/{re.escape(row['name'])}$")
        assert re.match(arn, row["arn"]), f"listed ARN shape: {row['arn']!r}"
        assert isinstance(row["createdTime"], datetime.datetime), (
            f"createdTime of {row['name']!r} was {row.get('createdTime')!r}"
        )

    gone = f"{prefix}-south"
    ca.delete_repository(domain=domain, repository=gone)
    _until(ca, prefix, {f"{prefix}-north"}, budget)

    listed = {r["name"] for r in _listed(ca, outsider)}
    assert listed == {outsider}, f"a listing by the other repository's own name gave {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
