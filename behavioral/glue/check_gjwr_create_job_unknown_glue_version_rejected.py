"""gjwr-create-job-unknown-glue-version-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-create-job-unknown-glue-version-rejected"
GROUP = "job-config"
SERVICES = ["glue"]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """CreateJob naming a Glue version the service does not offer is refused, and no job exists after.

    GlueVersion is validated against the service's catalogue, not just its string shape: "9.9" is
    syntactically a version and real AWS refuses it. The control, "4.0", is accepted and round-trips.
    """
    tok = ctx.unique_name("sim2real-gjwr-gv-")
    glue = ctx.client("glue")
    bad = f"{tok}-bad"

    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=bad)))
    got = _error(lambda: glue.create_job(
        Name=bad, Role=_role_arn(ctx, bad), GlueVersion="9.9",
        Command={"Name": "glueetl", "PythonVersion": "3", "ScriptLocation": f"s3://{bad}/job.py"}))
    assert got == ("InvalidInputException", "Glue version: 9.9 is invalid"), (
        f"CreateJob with GlueVersion '9.9' raised {got!r}, "
        f"expected ('InvalidInputException', 'Glue version: 9.9 is invalid')"
    )
    absent = _error_code(lambda: glue.get_job(JobName=bad))
    assert absent == "EntityNotFoundException", f"the refused create left a job behind ({absent!r})"

    good = _make_job(ctx, glue, f"{tok}-good")
    got_version = glue.get_job(JobName=good)["Job"].get("GlueVersion")
    assert got_version == "4.0", f"the control's GlueVersion came back as {got_version!r}"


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


def _error_code(fn) -> str:
    """The botocore Error.Code fn() raises. Raises on unexpected SUCCESS: an emulator that accepts
    what real AWS refuses is the strongest signal available."""
    try:
        fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code", "")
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
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=name)))
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
