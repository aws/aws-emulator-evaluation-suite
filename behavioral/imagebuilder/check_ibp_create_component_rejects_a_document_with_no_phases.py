"""ibp-create-component-rejects-a-document-with-no-phases."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-create-component-rejects-a-document-with-no-phases"
GROUP = "component-validation"
SERVICES = ['imagebuilder']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateComponent with a document that declares no phases is rejected
    InvalidParameterValueException and mints nothing: the same name then created with a valid
    document receives build version 1.
    """
    ib = ctx.client("imagebuilder")
    name = ctx.unique_name("sim2real-ibp-")
    bad = "name: install-awscli-v2\nschemaVersion: 1.0\n"
    got = _error_code(lambda: ib.create_component(
        name=name, semanticVersion="1.0.0", platform="Linux", data=bad), _undo_component(ctx))
    expected = ("InvalidParameterValueException",
                "The value supplied for parameter 'data' is not valid. Missing phases.")
    assert got == expected, f"no-phases document raised {got!r}, expected {expected!r}"
    # Positive control, which is also the absence check: the rejected create minted no build.
    arn = _component(ctx, name=name)
    assert arn.endswith(f"/{name}/1.0.0/1"), (
        f"the valid create after a rejected one returned {arn!r}; build 1 means nothing was minted")

#: A minimal valid component document with two phases.
_DOC = (
    "name: install-awscli-v2\n"
    "description: Installs AWS CLI version 2 on Amazon Linux 2\n"
    "schemaVersion: 1.0\n"
    "phases:\n"
    "  - name: build\n"
    "    steps:\n"
    "      - name: InstallAWSCLIv2\n"
    "        action: ExecuteBash\n"
    "        inputs:\n"
    "          commands:\n"
    "            - echo install\n"
    "  - name: validate\n"
    "    steps:\n"
    "      - name: ValidateAWSCLIv2\n"
    "        action: ExecuteBash\n"
    "        inputs:\n"
    "          commands:\n"
    "            - echo validate\n"
)


def _error_code(fn, undo=None) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. Raises when the call SUCCEEDS — after handing the
    response to `undo`, so an accepted create real AWS rejects does not leak."""
    try:
        resp = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    if undo is not None:
        undo(resp)
    raise AssertionError(f"the call succeeded; real AWS rejects it. Response: {resp!r}")


def _quiet(fn) -> None:
    """A teardown step: an already-absent resource is fine; any other failure raises."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NoSuchEntity"):
            raise


def _component(ctx, name=None, data=_DOC, version="1.0.0", **kw) -> str:
    ib = ctx.client("imagebuilder")
    name = name or ctx.unique_name("sim2real-ibp-")
    kw.setdefault("tags", {"sim2real": CHECK})
    arn = ib.create_component(name=name, semanticVersion=version, platform="Linux", data=data,
                              **kw)["componentBuildVersionArn"]
    ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_component(componentBuildVersionArn=arn)))
    return arn


def _undo_component(ctx):
    ib = ctx.client("imagebuilder")
    return lambda r: ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_component(
        componentBuildVersionArn=r["componentBuildVersionArn"])))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
