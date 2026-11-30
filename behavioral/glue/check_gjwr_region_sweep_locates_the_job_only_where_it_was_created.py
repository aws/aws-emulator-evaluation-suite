"""gjwr-region-sweep-locates-the-job-only-where-it-was-created."""

from __future__ import annotations

import sys

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-region-sweep-locates-the-job-only-where-it-was-created"
GROUP = "region-scoping"
SERVICES = ["glue"]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A per-region ListJobs sweep attributes a job to exactly the region that holds it: the job
    exists only in the other region, and a same-family decoy without its base name only in the home
    region, so a merged store or a base-name-blind filter yields the wrong region set.
    """
    home, other = ctx.region, _other_region(ctx)
    family = ctx.unique_name("sim2real-gjwr-fam-")
    base = f"{family}-RoleReport"
    target = _make_job(ctx, ctx.client("glue", region=other), f"{base}-{other}")
    decoy = _make_job(ctx, ctx.client("glue"), f"{family}-etl-usage-events-{home}")

    hits: dict[str, list[str]] = {}
    family_hits: dict[str, list[str]] = {}
    for region in (home, other):
        names = _job_names(ctx.client("glue", region=region))
        hits[region] = sorted(n for n in names if base in n)
        family_hits[region] = sorted(n for n in names if family in n)

    assert family_hits[home] == [decoy], (
        f"{home} lists family jobs {family_hits[home]!r}, expected only the decoy [{decoy!r}]"
    )
    assert family_hits[other] == [target], (
        f"{other} lists family jobs {family_hits[other]!r}, expected only the target [{target!r}]"
    )
    located = sorted(r for r, h in hits.items() if h)
    assert located == [other], (
        f"the sweep located {base!r} in {located!r} (per-region hits {hits!r}); "
        f"expected exactly [{other!r}]"
    )
    assert hits[other] == [target], f"{other} matched {hits[other]!r}, expected [{target!r}]"


def _other_region(ctx) -> str:
    """A second region distinct from ctx.region, for the two-region sweep."""
    # Region literals are deliberate: any two distinct commercial regions test the same claim.
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


def _error_code(fn) -> str:
    """The botocore Error.Code fn() raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code", "")
    raise AssertionError("the call under test SUCCEEDED where real AWS refuses it")


def _role_arn(ctx, name: str) -> str:
    """A role ARN in the caller's account. CreateJob does not resolve the role, so the role need
    not exist."""
    return f"arn:aws:iam::{ctx.account}:role/{name}"


def _make_job(ctx, glue, name: str, **kw) -> str:
    """CreateJob with its delete registered immediately after. DeleteJob is idempotent on real AWS,
    so the net needs no existence probe; a failed delete raises."""
    spec = {"Name": name, "Role": _role_arn(ctx, name + "-role"),
            "Command": {"Name": "glueetl", "PythonVersion": "3",
                        "ScriptLocation": f"s3://{name}-assets/scripts/job.py"},
            "GlueVersion": "4.0"}
    spec.update(kw)
    glue.create_job(**spec)

    def _net() -> None:
        try:
            glue.delete_job(JobName=name)
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"glue job {name}: {type(exc).__name__}: {exc}") from exc

    ctx.on_cleanup(_net)
    return name


def _job_names(glue, **kw) -> list[str]:
    """Every job name ListJobs returns, across all pages."""
    names: list[str] = []
    token = None
    while True:
        resp = glue.list_jobs(**({**kw, "NextToken": token} if token else kw))
        names.extend(resp.get("JobNames") or [])
        token = resp.get("NextToken")
        if not token:
            return names


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
