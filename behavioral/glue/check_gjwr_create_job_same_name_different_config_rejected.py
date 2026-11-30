"""gjwr-create-job-same-name-different-config-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-create-job-same-name-different-config-rejected"
GROUP = "job-config"
SERVICES = ["glue"]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A CreateJob reusing a name with an unchanged Command but a different Role is refused.

    Real AWS compares Role, not only Command: a repeat with the SAME Role is the accepted identical
    replay, but a DIFFERENT Role raises IdempotentParameterMismatchException and the stored job keeps its original role.
    """
    name = ctx.unique_name("sim2real-gjwr-mm-")
    glue = ctx.client("glue")
    role_a, role_b = _role_arn(ctx, name + "-role-a"), _role_arn(ctx, name + "-role-b")
    _make_job(ctx, glue, name, role_a)
    command = glue.get_job(JobName=name)["Job"]["Command"]
    original_role = glue.get_job(JobName=name)["Job"]["Role"]
    assert original_role == role_a, f"GetJob stored Role {original_role!r}, expected {role_a!r}"

    ok = glue.create_job(Name=name, Role=role_a, GlueVersion="4.0", Command=command)
    assert ok.get("Name") == name, f"the identical replay (control) returned {ok.get('Name')!r}"

    code, message = _error(lambda: glue.create_job(
        Name=name, Role=role_b, GlueVersion="4.0", Command=command))
    assert code == "IdempotentParameterMismatchException", (
        f"CreateJob reusing {name!r} with the same Command but a different Role raised {code!r}, "
        f"expected IdempotentParameterMismatchException"
    )
    assert message == "Job already submitted with different configuration.", (
        f"the mismatch message was {message!r}"
    )
    after = glue.get_job(JobName=name)["Job"]["Role"]
    assert after == role_a, f"the refused create rewrote Role to {after!r}, expected {role_a!r}"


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


def _make_job(ctx, glue, name: str, role: str, **kw) -> str:
    """CreateJob with its delete registered immediately after. DeleteJob is idempotent on real AWS,
    so the net needs no existence probe; a failed delete raises."""
    spec = {"Name": name, "Role": role,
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
