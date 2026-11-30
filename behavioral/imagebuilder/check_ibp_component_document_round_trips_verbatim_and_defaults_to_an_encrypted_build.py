"""ibp-component-document-round-trips-verbatim-and-defaults-to-an-encrypted-build."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-component-document-round-trips-verbatim-and-defaults-to-an-encrypted-build"
GROUP = "component-round-trip"
SERVICES = ['imagebuilder']


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetComponent returns the YAML document byte-for-byte, the declared name/version/platform, the
    documented defaults for what was omitted (type BUILD, encrypted true) and no kmsKeyId;
    CreateComponent's latestVersionReferences derive the four wildcard ARNs from the version.
    """
    ib = ctx.client("imagebuilder")
    name = ctx.unique_name("sim2real-ibp-")
    resp = ib.create_component(name=name, semanticVersion="1.0.0", platform="Linux", data=_DOC,
                               description="Installs AWS CLI v2 on Amazon Linux 2",
                               tags={"sim2real": CHECK})
    arn = resp["componentBuildVersionArn"]
    ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_component(componentBuildVersionArn=arn)))
    assert arn.endswith(f":component/{name}/1.0.0/1"), f"build version ARN is {arn!r}"
    base = arn.rsplit("/", 2)[0]
    refs = resp["latestVersionReferences"]
    want = {"latestVersionArn": f"{base}/x.x.x", "latestMajorVersionArn": f"{base}/1.x.x",
            "latestMinorVersionArn": f"{base}/1.0.x", "latestPatchVersionArn": f"{base}/1.0.0"}
    assert refs == want, f"latestVersionReferences {refs!r}, expected {want!r}"

    comp = ib.get_component(componentBuildVersionArn=arn)["component"]
    assert comp["data"] == _DOC, f"stored document differs from the submitted one: {comp['data']!r}"
    got = {k: comp.get(k) for k in ("arn", "name", "version", "platform", "type", "encrypted")}
    want = {"arn": arn, "name": name, "version": "1.0.0", "platform": "Linux", "type": "BUILD",
            "encrypted": True}
    assert got == want, f"GetComponent returned {got!r}, expected {want!r}"
    assert comp["state"]["status"] == "ACTIVE", f"component state {comp['state']!r}"
    assert comp["description"] == "Installs AWS CLI v2 on Amazon Linux 2", (
        f"description {comp['description']!r}")
    assert "kmsKeyId" not in comp, (
        f"no key was supplied, yet GetComponent reports kmsKeyId={comp['kmsKeyId']!r}")

#: A minimal valid component document with a build and a validate phase.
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


def _quiet(fn) -> None:
    """A teardown step: an already-absent resource is fine; any other failure raises."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NoSuchEntity"):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
