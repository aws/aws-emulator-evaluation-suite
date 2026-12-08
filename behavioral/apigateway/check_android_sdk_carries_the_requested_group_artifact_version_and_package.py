"""android-sdk-carries-the-requested-group-artifact-version-and-package."""
from __future__ import annotations

import io
import re
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "android-sdk-carries-the-requested-group-artifact-version-and-package"
GROUP = "sdk-generation"
SERVICES = ["apigateway"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetSdk for android writes the requested groupId, artifactId and artifactVersion into the
    project's build file and places the generated client under the invokerPackage directory.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-generate-sdk-cli.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-androidsdk-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                statusCode="200", responseTemplates={"application/json": "{}"})
    stage = "beta"
    ag.create_deployment(restApiId=api_id, stageName=stage)

    # Per-run values, so the build file can only carry them if the generator used the request.
    token = "z" + re.sub(r"[^a-z0-9]", "", ctx.unique_name("s").lower())[-10:]
    group_id = f"org.example.{token}"
    invoker_package = f"org.example.{token}.client"
    artifact_id = f"orders-{token}"
    artifact_version = "3.1.4"

    sdk = ag.get_sdk(restApiId=api_id, stageName=stage, sdkType="android", parameters={
        "groupId": group_id, "invokerPackage": invoker_package,
        "artifactId": artifact_id, "artifactVersion": artifact_version,
    })
    blob = sdk["body"].read()
    assert blob[:2] == b"PK", f"the android SDK is not a zip archive; it starts {blob[:8]!r}"
    archive = zipfile.ZipFile(io.BytesIO(blob))
    names = archive.namelist()

    package_dir = "/" + invoker_package.replace(".", "/") + "/"
    sources = [n for n in names if package_dir in "/" + n and n.endswith(".java")]
    assert sources, f"no generated .java file sits under {package_dir!r}; the archive holds {names[:40]!r}"

    poms = [n for n in names if n.rsplit("/", 1)[-1] == "pom.xml"]
    assert len(poms) == 1, f"expected one pom.xml in the android SDK, found {poms!r} among {names[:40]!r}"
    pom = archive.read(poms[0]).decode("utf-8")
    for tag, want in (("groupId", group_id), ("artifactId", artifact_id), ("version", artifact_version)):
        assert f"<{tag}>{want}</{tag}>" in pom, (
            f"pom.xml carries no <{tag}>{want}</{tag}>; its <{tag}> values are "
            f"{re.findall(f'<{tag}>([^<]*)</{tag}>', pom)[:6]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
