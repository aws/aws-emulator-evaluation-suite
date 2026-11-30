"""gjwr-create-job-worker-type-without-worker-count-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-create-job-worker-type-without-worker-count-rejected"
GROUP = "job-config"
SERVICES = ["glue"]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """CreateJob with WorkerType but no NumberOfWorkers is refused with InvalidInputException
    ("Please set both Worker Type and Number of Workers.") and leaves no job behind; the control
    that declares both is created with exactly that capacity.
    """
    tok = ctx.unique_name("sim2real-gjwr-wt-")
    glue = ctx.client("glue")
    bad = f"{tok}-bad"

    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=bad), "EntityNotFoundException"))
    code, message = _error(lambda: glue.create_job(
        Name=bad, Role=_role_arn(ctx, bad), GlueVersion="4.0", WorkerType="G.1X",
        Command={"Name": "glueetl", "PythonVersion": "3", "ScriptLocation": f"s3://{bad}/job.py"}))
    assert (code, message) == ("InvalidInputException", "Please set both Worker Type and Number of Workers."), (
        f"CreateJob with WorkerType and no NumberOfWorkers raised {(code, message)!r}"
    )
    absent = _error(lambda: glue.get_job(JobName=bad))
    assert absent == ("EntityNotFoundException", "Job not found."), (
        f"the refused create left a job behind ({absent!r})"
    )

    good = _make_job(ctx, glue, f"{tok}-good", WorkerType="G.1X", NumberOfWorkers=2)
    job = glue.get_job(JobName=good)["Job"]
    assert (job.get("WorkerType"), job.get("NumberOfWorkers")) == ("G.1X", 2), (
        f"the control came back with {(job.get('WorkerType'), job.get('NumberOfWorkers'))!r}"
    )


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal fn() raises. Raises on unexpected SUCCESS: an emulator that
    accepts what real AWS refuses is the strongest signal available."""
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


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_job(ctx, glue, name: str, **kw) -> str:
    """CreateJob with its delete registered immediately after; DeleteJob is idempotent on real AWS."""
    spec = {"Name": name, "Role": _role_arn(ctx, name + "-role"),
            "Command": {"Name": "glueetl", "PythonVersion": "3",
                        "ScriptLocation": f"s3://{name}-assets/scripts/job.py"},
            "GlueVersion": "4.0"}
    spec.update(kw)
    glue.create_job(**spec)
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=name), "EntityNotFoundException"))
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
