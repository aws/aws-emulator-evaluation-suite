"""gjwr-list-jobs-tag-filter-selects-only-the-matching-job."""

from __future__ import annotations

import sys

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-list-jobs-tag-filter-selects-only-the-matching-job"
GROUP = "region-scoping"
SERVICES = ["glue"]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """ListJobs' server-side Tags filter returns exactly the job carrying that tag value, per region:
    not a sibling with the same key and another value, and not the other region's job with the
    identical key and value."""
    other = _other_region(ctx)
    tok = ctx.unique_name("sim2real-gjwr-tag-")
    g_home, g_other = ctx.client("glue"), ctx.client("glue", region=other)
    match = _make_job(ctx, g_home, f"{tok}-match", Tags={"Stack": tok})
    sibling = _make_job(ctx, g_home, f"{tok}-sibling", Tags={"Stack": f"{tok}-other"})
    foreign = _make_job(ctx, g_other, f"{tok}-foreign", Tags={"Stack": tok})

    here = sorted(_job_names(g_home, Tags={"Stack": tok}))
    assert here == [match], (
        f"{ctx.region}: ListJobs(Tags={{'Stack': tok}}) returned {here!r}, expected [{match!r}] "
        f"(sibling {sibling!r} differs in value; {foreign!r} lives in {other})"
    )
    there = sorted(_job_names(g_other, Tags={"Stack": tok}))
    assert there == [foreign], (
        f"{other}: ListJobs(Tags={{'Stack': tok}}) returned {there!r}, expected [{foreign!r}]"
    )


# ===== helpers =====
def _other_region(ctx) -> str:
    """The second region of the pair. The task is a two-region diagnosis, so every check needs one
    region besides the check's own; it is derived from ctx.region so the pair never collapses to one."""
    # Region literals, deliberately: the pair is the check's subject, not a resource location; any
    # two distinct commercial regions grade the same claim.
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


def _error_code(fn) -> str:
    """The botocore Error.Code fn() raises. Raises on unexpected SUCCESS: an emulator that accepts
    what real AWS refuses is the strongest signal available, and a falsy sentinel would hide it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code", "")
    raise AssertionError("the call under test SUCCEEDED where real AWS refuses it")


def _role_arn(ctx, name: str) -> str:
    """A role ARN in the check's account. CreateJob does not resolve the role (measured: a job naming a
    role that does not exist is accepted), so a Glue-only check needs no IAM resource at all."""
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
    """Every job name ListJobs returns, paginated: the account may hold other jobs, so page one is not
    the answer."""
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
