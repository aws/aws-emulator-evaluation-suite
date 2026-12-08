"""ruby-sdk-parameters-name-the-generated-gem."""
from __future__ import annotations

import io
import random
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ruby-sdk-parameters-name-the-generated-gem"
GROUP = "sdk-generation"
SERVICES = ["apigateway"]

_STAGE = "v1"


def _calm(fn, *, attempts=8):
    """fn(), retried only while the control plane answers TooManyRequestsException."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(8.0, 0.5 * 2 ** attempt) + random.uniform(0, 0.3))
    raise AssertionError("unreachable")


def _drop_api(ag, api_id):
    """Delete the REST API; only NotFoundException means it is already gone."""
    try:
        _calm(lambda: ag.delete_rest_api(restApiId=api_id), attempts=10)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _sdk(ag, api_id, params):
    """The generated ruby SDK as {member name: text}."""
    out = _calm(lambda: ag.get_sdk(restApiId=api_id, stageName=_STAGE, sdkType="ruby", parameters=params))
    blob = out["body"].read()
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        return {n: zf.read(n).decode(errors="replace") for n in zf.namelist() if not n.endswith("/")}


def _assert_gem(files, *, gem, version, summary, module):
    """The SDK zip holds one gem directory named ``gem`` whose gemspec, VERSION, client and modules agree."""
    roots = {name.split("/")[1] for name in files if name.startswith("generated_src/")}
    assert roots == {gem}, f"the SDK's gem directories are {sorted(roots)!r}, expected [{gem!r}]"
    top = f"generated_src/{gem}"
    spec = files.get(f"{top}/{gem}.gemspec")
    assert spec is not None, f"no {gem}.gemspec among {sorted(files)!r}"
    fields = dict(re.findall(r"^\s*spec\.(name|summary)\s*=\s*'([^']*)'", spec, re.M))
    assert fields == {"name": gem, "summary": summary}, f"the gemspec declares {fields!r}"
    assert files.get(f"{top}/VERSION", "").strip() == version, (
        f"VERSION reads {files.get(f'{top}/VERSION')!r}, expected {version!r}")
    entry = files.get(f"{top}/lib/{gem}.rb")
    assert entry is not None and f"require_relative '{gem}/client'" in entry, (
        f"lib/{gem}.rb does not load the client: {entry and entry[:300]!r}")
    client = files.get(f"{top}/lib/{gem}/client.rb", "")
    assert re.search(rf"^module {module}\n", client, re.M) and re.search(r"^\s*class Client\b", client, re.M), (
        f"client.rb does not define {module}::Client: {client[:400]!r}")
    errors = files.get(f"{top}/lib/{gem}/errors.rb", "")
    assert errors.startswith(f"module {module}\n"), f"errors.rb opens {errors[:60]!r}"
    types = files.get(f"{top}/lib/{gem}/types.rb", "")
    # With no operationName, the operation is named from the HTTP verb and the path parts.
    shapes = re.findall(r"^\s*class (\w+) <", types, re.M)
    assert shapes == ["GetWidgetsRequest", "GetWidgetsResponse"], f"types.rb declares {shapes!r}"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetSdk for ruby names the gem, its version and its client after the service.name,
    ruby.gem-name and ruby.gem-version parameters, and the version defaults to 1.0.0.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-generate-sdk-cli.html
    """
    ag = ctx.client("apigateway")
    api = _calm(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-rubysdk-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK}))
    api_id = api["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))

    res = _calm(lambda: ag.create_resource(restApiId=api_id, parentId=api["rootResourceId"],
                                           pathPart="widgets"))["id"]
    _calm(lambda: ag.put_method(restApiId=api_id, resourceId=res, httpMethod="GET",
                                authorizationType="AWS_IAM"))
    _calm(lambda: ag.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="MOCK",
                                     requestTemplates={"application/json": '{"statusCode": 200}'}))
    _calm(lambda: ag.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                                         statusCode="200"))
    _calm(lambda: ag.create_deployment(restApiId=api_id, stageName=_STAGE))

    named = _sdk(ag, api_id, {"service.name": "WidgetShop", "ruby.gem-name": "widget-depot",
                              "ruby.gem-version": "4.2.7"})
    _assert_gem(named, gem="widget-depot", version="4.2.7", summary=api["name"], module="WidgetShop")

    # Without ruby.gem-name and ruby.gem-version the gem is named after the lower-cased
    # service.name with an -sdk suffix, at the documented default version.
    plain = _sdk(ag, api_id, {"service.name": "PartsDesk"})
    _assert_gem(plain, gem="partsdesk-sdk", version="1.0.0", summary=api["name"], module="PartsDesk")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
