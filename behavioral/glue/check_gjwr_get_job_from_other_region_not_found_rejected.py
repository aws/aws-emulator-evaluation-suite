"""gjwr-get-job-from-other-region-not-found-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-get-job-from-other-region-not-found-rejected"
GROUP = "region-scoping"
SERVICES = ["glue"]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """GetJob through the other region's endpoint refuses a job that exists one region over.

    A Glue job is regional: the same account and name under a different regional endpoint is a
    different namespace, so the region holding it answers the record and the other refuses.
    """
    home, other = ctx.region, _other_region(ctx)
    g_home, g_other = ctx.client("glue"), ctx.client("glue", region=other)
    name = _make_job(ctx, g_home, ctx.unique_name("sim2real-gjwr-job-"))

    # Positive control: the home region serves it.
    got = g_home.get_job(JobName=name)["Job"]
    assert got["Name"] == name, f"{home}: GetJob returned {got.get('Name')!r}, expected {name!r}"

    code, message = _error_code(lambda: g_other.get_job(JobName=name))
    assert (code, message) == ("EntityNotFoundException", "Job not found."), (
        f"{other}: GetJob for a job created in {home} raised {(code, message)!r}, "
        f"expected ('EntityNotFoundException', 'Job not found.') — jobs are region-scoped"
    )
    # The refusal changed nothing: the job is still served where it lives.
    again = g_home.get_job(JobName=name)["Job"]
    assert again["Command"] == got["Command"], (
        f"{home}: the job's Command changed after a foreign-region lookup: "
        f"{again['Command']!r} != {got['Command']!r}"
    )


def _other_region(ctx) -> str:
    """The second region of the pair. The task is a two-region diagnosis, so every check needs one
    region besides the account's; it is derived from ctx.region so the pair never collapses to one."""
    # Region literals, deliberately: the pair is the check's subject, not a resource location; any
    # two distinct commercial regions grade the same claim.
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


def _error_code(fn) -> tuple[str, str]:
    """The botocore (Error.Code, Error.Message) fn() raises. Raises on unexpected SUCCESS: an
    emulator that accepts what real AWS refuses is the strongest signal available."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError("the call under test SUCCEEDED where real AWS refuses it")


def _role_arn(ctx, name: str) -> str:
    """A role ARN in the caller's account. CreateJob does not resolve the role (measured: a job naming a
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
