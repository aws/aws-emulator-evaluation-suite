"""gjwr-get-jobs-full-definitions-are-region-scoped."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "gjwr-get-jobs-full-definitions-are-region-scoped"
GROUP = "region-scoping"
SERVICES = ["glue"]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """GetJobs' full-definition listing is scoped to the region holding the job, not merely its
    name: the home region's listing carries only its own decoy's definition, and the other region's
    carries the target's definition with the exact Role, Command and GlueVersion it was created with.
    """
    home, other = ctx.region, _other_region(ctx)
    family = ctx.unique_name("sim2real-gjwr-cli-")
    base = f"{family}-RoleReport"
    glue = ctx.client("glue")
    g_other = ctx.client("glue", region=other)
    target = _make_job(ctx, g_other, f"{base}-{other}")
    decoy = _make_job(ctx, glue, f"{family}-etl-{home}")

    home_family = sorted(j["Name"] for j in _full_jobs(glue) if family in j["Name"])
    assert home_family == [decoy], (
        f"{home}: GetJobs' family definitions are {home_family!r}, expected only the decoy [{decoy!r}]"
    )
    other_family = [j for j in _full_jobs(g_other) if family in j["Name"]]
    other_names = sorted(j["Name"] for j in other_family)
    assert other_names == [target], (
        f"{other}: GetJobs' family definitions are {other_names!r}, expected only the target [{target!r}]"
    )

    definition = other_family[0]
    want_role = _role_arn(ctx, target + "-role")
    want_command = {"Name": "glueetl", "PythonVersion": "3",
                     "ScriptLocation": f"s3://{target}-assets/scripts/job.py"}
    assert definition["Role"] == want_role, (
        f"{other}: GetJobs reported Role {definition['Role']!r} for {target!r}, expected {want_role!r}"
    )
    assert definition["Command"] == want_command, (
        f"{other}: GetJobs reported Command {definition['Command']!r} for {target!r}, "
        f"expected {want_command!r}"
    )
    assert definition["GlueVersion"] == "4.0", (
        f"{other}: GetJobs reported GlueVersion {definition['GlueVersion']!r} for {target!r}, "
        f"expected '4.0'"
    )


# ===== helpers =====
def _other_region(ctx) -> str:
    """The second region of the pair. The task is a two-region diagnosis, so every check needs one
    region besides the caller's; it is derived from ctx.region so the pair never collapses to one."""
    # Region literals, deliberately: the pair is the check's subject, not a resource location; any
    # two distinct commercial regions grade the same claim.
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


def _role_arn(ctx, name: str) -> str:
    """A role ARN in the caller's account. CreateJob does not resolve the role (a job naming a role
    that does not exist is accepted), so a Glue-only check needs no IAM resource at all."""
    return f"arn:aws:iam::{ctx.account}:role/{name}"


def _make_job(ctx, glue, name: str, **kw) -> str:
    """CreateJob with its delete registered immediately after; a failed delete raises."""
    spec = {"Name": name, "Role": _role_arn(ctx, name + "-role"),
            "Command": {"Name": "glueetl", "PythonVersion": "3",
                        "ScriptLocation": f"s3://{name}-assets/scripts/job.py"},
            "GlueVersion": "4.0", "Tags": {"sim2real": CHECK}}
    spec.update(kw)
    glue.create_job(**spec)

    def _net() -> None:
        try:
            glue.delete_job(JobName=name)
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"glue job {name}: {type(exc).__name__}: {exc}") from exc

    ctx.on_cleanup(_net)
    return name


def _full_jobs(glue, **kw) -> list[dict]:
    """Every job definition GetJobs returns, paginated: the account is shared with other jobs, so
    page one is not the answer."""
    jobs: list[dict] = []
    token = None
    while True:
        resp = glue.get_jobs(**({**kw, "NextToken": token} if token else kw))
        jobs.extend(resp.get("Jobs") or [])
        token = resp.get("NextToken")
        if not token:
            return jobs


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
