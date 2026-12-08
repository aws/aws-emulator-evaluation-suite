"""get-sdk-ruby-parameters-name-the-generated-gem."""
from __future__ import annotations

import io
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-sdk-ruby-parameters-name-the-generated-gem"
GROUP = "sdk-generation"
SERVICES = ["apigateway"]

_STAGE = "rel"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_api(ag, api_id: str) -> None:
    """DeleteRestApi has a low per-account rate; back off on its throttle, at most 8 tries."""
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(20.0, 2.0 * 2 ** attempt))


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetSdk for sdkType ruby builds the gem that service.name, ruby.gem-name and ruby.gem-version
    describe: the gemspec names the requested gem and reads spec.version from the archive's
    VERSION file, which holds the requested version.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-generate-sdk-cli.html
    """
    ag = ctx.client("apigateway")
    token = ctx.unique_name("")[:8]
    gem = f"stock_{token}"
    version = f"2.{int(token[:4], 16) % 97}.{int(token[4:], 16) % 89}"
    service = f"Stock{token.upper()}"

    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-rubysdk-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: _drop_api(ag, a), "NotFoundException"))
    root = next(r["id"] for p in ag.get_paginator("get_resources").paginate(restApiId=api_id)
                for r in p["items"] if r["path"] == "/")
    rid = ag.create_resource(restApiId=api_id, parentId=root, pathPart="levels")["id"]
    ag.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)

    asked = {"service.name": service, "ruby.gem-name": gem, "ruby.gem-version": version}
    unnamed = {k: v for k, v in asked.items() if k != "service.name"}
    try:
        ag.get_sdk(restApiId=api_id, stageName=_STAGE, sdkType="ruby", parameters=unnamed)
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("GetSdk ruby without service.name returned an SDK")
    assert err == ("BadRequestException", "Required SDK properties are missing: [service.name]"), (
        f"GetSdk ruby without service.name was refused with {err!r}")

    sdk = ag.get_sdk(restApiId=api_id, stageName=_STAGE, sdkType="ruby", parameters=asked)
    archive = zipfile.ZipFile(io.BytesIO(sdk["body"].read()))
    names = archive.namelist()
    top = f"generated_src/{gem}/"
    stray = [n for n in names if not n.startswith(top)]
    assert names and not stray, f"entries outside {top!r}: {stray[:5]!r} of {len(names)}"
    for need in (f"{gem}.gemspec", "VERSION", f"lib/{gem}.rb", f"lib/{gem}/client.rb"):
        assert top + need in names, f"{need!r} is not in the archive: {names!r}"

    spec = archive.read(f"{top}{gem}.gemspec").decode()
    spec_names = [ln.split("=", 1)[1].strip().strip("'\"") for ln in spec.splitlines()
                  if ln.strip().startswith("spec.name ")]
    assert spec_names == [gem], f"the gemspec names the gem {spec_names!r}, expected [{gem!r}]"
    spec_versions = [ln.split("=", 1)[1].strip() for ln in spec.splitlines()
                     if ln.strip().startswith("spec.version ")]
    assert len(spec_versions) == 1 and "File.read" in spec_versions[0] and (
        "'../VERSION'" in spec_versions[0]), (
        f"the gemspec sets spec.version to {spec_versions!r}, expected one read of ../VERSION")
    shipped = archive.read(f"{top}VERSION").decode().strip()
    assert shipped == version, f"the gem's VERSION reads {shipped!r}, expected {version!r}"

    for src in (f"lib/{gem}.rb", f"lib/{gem}/client.rb"):
        lines = archive.read(top + src).decode().splitlines()
        assert f"module {service}" in lines, (
            f"{src} declares modules {[ln for ln in lines if ln.startswith('module ')]!r}, "
            f"expected 'module {service}'")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
