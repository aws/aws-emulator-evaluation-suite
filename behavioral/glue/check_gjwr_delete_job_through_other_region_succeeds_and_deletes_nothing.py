"""gjwr-delete-job-through-other-region-succeeds-and-deletes-nothing."""

from __future__ import annotations

import sys

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-delete-job-through-other-region-succeeds-and-deletes-nothing"
GROUP = "region-scoping"
SERVICES = ["glue"]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """DeleteJob through the wrong region returns success with the name — and the job survives.
    DeleteJob is idempotent, so a name the region does not hold answers 200 with the JobName
    echoed, while the job is still served unchanged by its own region."""
    other = _other_region(ctx)
    name = ctx.unique_name("sim2real-gjwr-del-")
    glue = ctx.client("glue")
    _make_job(ctx, glue, name)
    before = glue.get_job(JobName=name)["Job"]

    resp = ctx.client("glue", region=other).delete_job(JobName=name)
    assert resp.get("JobName") == name, (
        f"{other}: DeleteJob for a name it does not hold returned {resp.get('JobName')!r}, "
        f"expected the name echoed back"
    )
    after = glue.get_job(JobName=name)["Job"]
    assert after["CreatedOn"] == before["CreatedOn"], (
        f"{ctx.region}: the job was re-created or replaced after a foreign-region delete: "
        f"CreatedOn {before['CreatedOn']!r} -> {after['CreatedOn']!r}"
    )

    # And the same call through the right region really deletes it.
    assert glue.delete_job(JobName=name).get("JobName") == name, "the home-region delete did not echo"
    want = ("EntityNotFoundException", "Job not found.")
    got = _error(lambda: glue.get_job(JobName=name))
    assert got == want, f"GetJob after the home-region delete raised {got!r}, expected {want!r}"


# ===== helpers =====
def _other_region(ctx) -> str:
    """The second region of the pair. The task is a two-region diagnosis, so every check needs one
    region besides the check's own; it is derived from ctx.region so the pair never collapses to one."""
    # Region literals, deliberately: the pair is the check's subject, not a resource location; any
    # two distinct commercial regions grade the same claim.
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


def _error(fn) -> tuple[str, str]:
    """The botocore (Error.Code, Error.Message) fn() raises. Raises on unexpected SUCCESS: an
    emulator that accepts what real AWS refuses is the strongest signal available, and a falsy
    sentinel would hide it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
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
