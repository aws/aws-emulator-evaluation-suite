"""gjwr-get-tags-with-other-regions-job-arn-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-get-tags-with-other-regions-job-arn-rejected"
GROUP = "region-scoping"
SERVICES = ["glue"]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """GetTags with a job ARN naming another region is refused by this region's endpoint.

    A Glue job ARN carries its region, and the ARN — not the endpoint — is the natural handle an
    operator copies out of a stack; real AWS resolves it only at the endpoint of the region it names.
    """
    home, other = ctx.region, _other_region(ctx)
    name = ctx.unique_name("sim2real-gjwr-arn-")
    g_home = ctx.client("glue")
    _make_job(ctx, g_home, name, Tags={"Stack": name})
    arn = f"arn:aws:glue:{home}:{ctx.account}:job/{name}"

    tags_here = g_home.get_tags(ResourceArn=arn).get("Tags")
    assert tags_here == {"Stack": name}, f"{home}: GetTags returned {tags_here!r}"

    code, message = _error_code(lambda: ctx.client("glue", region=other).get_tags(ResourceArn=arn))
    assert (code, message) == ("EntityNotFoundException", "Job not found."), (
        f"{other}: GetTags for a {home} job ARN raised {(code, message)!r}, "
        f"expected ('EntityNotFoundException', 'Job not found.')"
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
