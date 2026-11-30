"""gjwr-create-job-max-capacity-alongside-workers-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-create-job-max-capacity-alongside-workers-rejected"
GROUP = "job-config"
SERVICES = ["glue"]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """CreateJob setting MaxCapacity together with WorkerType and NumberOfWorkers is refused.

    The two capacity models are mutually exclusive on Glue 2.0+: the combination is refused and
    creates nothing, while a control that sets workers only has the service derive MaxCapacity from them.
    """
    tok = ctx.unique_name("sim2real-gjwr-mc-")
    glue = ctx.client("glue")
    bad = f"{tok}-bad"

    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=bad), "EntityNotFoundException"))
    got = _error(lambda: glue.create_job(
        Name=bad, Role=_role_arn(ctx, bad), GlueVersion="4.0", WorkerType="G.1X",
        NumberOfWorkers=2, MaxCapacity=2.0,
        Command={"Name": "glueetl", "PythonVersion": "3", "ScriptLocation": f"s3://{bad}/job.py"}))
    assert got == (
        "InvalidInputException",
        "Please do not set Max Capacity if using Worker Type and Number of Workers.",
    ), (
        f"CreateJob with MaxCapacity plus a worker config raised {got!r}, expected "
        "('InvalidInputException', 'Please do not set Max Capacity if using Worker Type and "
        "Number of Workers.')"
    )
    absent = _error(lambda: glue.get_job(JobName=bad))
    assert absent == ("EntityNotFoundException", "Job not found."), (
        f"the refused create left a job behind ({absent!r})"
    )

    good = _make_job(ctx, glue, f"{tok}-good", WorkerType="G.2X", NumberOfWorkers=3)
    job = glue.get_job(JobName=good)["Job"]
    derived = (job.get("WorkerType"), job.get("NumberOfWorkers"), job.get("MaxCapacity"))
    assert derived == ("G.2X", 3, 6.0), (
        f"the control came back with {derived!r}, expected ('G.2X', 3, 6.0) — MaxCapacity is derived"
    )


def _teardown(undo, *not_found: str):
    """``undo()`` where a failed delete raises; only ``not_found`` codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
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
    so the net needs no existence probe."""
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
