"""get-sdk-android-parameters-shape-generated-project."""
from __future__ import annotations

import io
import time
import zipfile
import xml.etree.ElementTree as ET

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-sdk-android-parameters-shape-generated-project"
GROUP = "sdk-generation"
SERVICES = ["apigateway"]

_POM_NS = "{http://maven.apache.org/POM/4.0.0}"


def _gone_ok(undo):
    """A teardown that treats NotFoundException as already deleted and backs off on throttling."""

    def run_undo() -> None:
        pause = 2.0
        for attempt in range(8):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NotFoundException":
                    return
                if code != "TooManyRequestsException" or attempt == 7:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _pom_coordinates(archive):
    """groupId, artifactId and version declared at the top level of the project's pom.xml."""
    poms = [n for n in archive.namelist() if n.rsplit("/", 1)[-1] == "pom.xml"]
    assert len(poms) == 1, f"expected one pom.xml in the SDK zip, found {poms!r}"
    root = ET.fromstring(archive.read(poms[0]))
    return tuple(
        (root.findtext(f"{_POM_NS}{tag}") or root.findtext(tag))
        for tag in ("groupId", "artifactId", "version")
    )


@tags("axis:happy-path", "cap:c3", "concern:negative-classes", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An android GetSdk builds a Maven project carrying the groupId, artifactId and artifactVersion
    given, with its client under invokerPackage; leaving invokerPackage out is refused.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-generate-sdk-cli.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-androidsdk-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_gone_ok(lambda: ag.delete_rest_api(restApiId=api_id)))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                statusCode="200")
    stage = "sdk"
    ag.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_gone_ok(lambda: ag.delete_stage(restApiId=api_id, stageName=stage)))

    token = ctx.unique_name("p").replace("-", "").lower()[-10:]
    params = {
        "groupId": f"com.example.{token}",
        "invokerPackage": f"com.example.{token}.client",
        "artifactId": f"orders-{token}",
        "artifactVersion": "3.1.4",
    }
    sdk = ag.get_sdk(restApiId=api_id, stageName=stage, sdkType="android", parameters=params)
    data = sdk["body"].read()
    archive = zipfile.ZipFile(io.BytesIO(data))
    names = archive.namelist()

    coords = _pom_coordinates(archive)
    want = (params["groupId"], params["artifactId"], params["artifactVersion"])
    assert coords == want, f"pom.xml declares (groupId, artifactId, version)={coords!r}, want {want!r}"

    package_dir = params["invokerPackage"].replace(".", "/") + "/"
    sources = [n for n in names if n.endswith(".java") and f"/{package_dir}" in f"/{n}"]
    assert sources, f"no .java source under {package_dir!r}; the zip holds {names[:40]!r}"
    declared = {
        line.strip()
        for name in sources
        for line in archive.read(name).decode().splitlines()
        if line.startswith("package ")
    }
    assert f"package {params['invokerPackage']};" in declared, (
        f"sources under {package_dir!r} declare packages {sorted(declared)!r}"
    )

    partial = {k: v for k, v in params.items() if k != "invokerPackage"}
    got = _refusal(lambda: ag.get_sdk(restApiId=api_id, stageName=stage, sdkType="android",
                                      parameters=partial))
    assert got == (
        "BadRequestException",
        "You must supply groupId, artifactId, artifactVersion and invokerPackage"
        " for Android SDK generation",
    ), (
        f"android GetSdk without invokerPackage answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
