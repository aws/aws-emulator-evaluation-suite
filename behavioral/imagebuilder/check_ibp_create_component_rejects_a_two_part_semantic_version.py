"""ibp-create-component-rejects-a-two-part-semantic-version."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-create-component-rejects-a-two-part-semantic-version"
GROUP = "component-validation"
SERVICES = ['imagebuilder']

_EXPECTED_MESSAGE = (
    "The value supplied for parameter 'semanticVersion' is not valid. "
    "semanticVersion must match pattern ^[0-9]+\\.[0-9]+\\.[0-9]+$"
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateComponent rejects a two-part semanticVersion ('1.0') as a pattern mismatch, citing the
    major.minor.patch regex, and creates nothing; the identical call with '1.0.0' succeeds.
    """
    ib = ctx.client("imagebuilder")
    name = ctx.unique_name("sim2real-ibp-")
    code, message = _error(lambda: ib.create_component(
        name=name, semanticVersion="1.0", platform="Linux", data=_DOC), _undo_component(ctx))
    assert code == "InvalidParameterValueException", f"semanticVersion '1.0' raised {code!r}"
    assert message == _EXPECTED_MESSAGE, f"semanticVersion '1.0' raised message {message!r}"

    listed = ib.list_components(
        owner="Self", filters=[{"name": "name", "values": [name]}])["componentVersionList"]
    assert listed == [], f"expected no component versions under {name!r}, found {listed!r}"

    arn = _component(ctx, name=name, version="1.0.0")
    assert arn.endswith("/1.0.0/1"), f"control returned {arn!r}"
    got = ib.get_component(componentBuildVersionArn=arn)["component"]
    assert got["arn"] == arn, f"get_component returned arn {got.get('arn')!r}, expected {arn!r}"
    assert got["version"] == "1.0.0", f"get_component returned version {got.get('version')!r}"

#: A minimal valid component document, shaped like the task's install-awscli-v2 component.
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


def _error(fn, undo=None) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. Raises when the call SUCCEEDS — after handing the
    response to `undo`, so an accepted create real AWS rejects does not leak."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    if undo is not None:
        undo(resp)
    raise AssertionError(f"the call succeeded; real AWS rejects it. Response: {resp!r}")


def _delete_component(ib, arn) -> None:
    try:
        ib.delete_component(componentBuildVersionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _component(ctx, name=None, data=_DOC, version="1.0.0", **kw) -> str:
    ib = ctx.client("imagebuilder")
    name = name or ctx.unique_name("sim2real-ibp-")
    kw.setdefault("tags", {"sim2real": CHECK})
    arn = ib.create_component(name=name, semanticVersion=version, platform="Linux", data=data,
                              **kw)["componentBuildVersionArn"]
    ctx.on_cleanup(lambda: _delete_component(ib, arn))
    return arn


def _undo_component(ctx):
    ib = ctx.client("imagebuilder")
    return lambda r: ctx.on_cleanup(lambda: _delete_component(ib, r["componentBuildVersionArn"]))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
