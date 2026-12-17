"""private-api-is-not-served-outside-its-vpc-until-made-regional."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "private-api-is-not-served-outside-its-vpc-until-made-regional"
GROUP = "private-endpoints"
SERVICES = ["apigateway", "ec2"]

_STAGE = "probe"
_SERVED = '{"served": "mock"}'


def _ec2_tags(kind: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]


def _teardown(undo, *not_found: str):
    """Wrap ``undo`` for ctx.on_cleanup: only the named not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, *, budget_s: float, what: str):
    """Re-read until the predicate holds; start at 2 s between reads and fail with the last read."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 180.0))


def _paced(fn, attempts: int = 10):
    """Retry ``fn`` with a growing pause while API Gateway answers its per-account pacing code."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(4.0 * (attempt + 1), 35.0))
    raise AssertionError("unreachable")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_get(ctx, url: str) -> tuple[int | None, str]:
    """(status, body) of a SigV4-signed GET; a request that gets no HTTP answer reads as
    (None, the class name of the transport error), so a name that does not resolve is told apart."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    signed = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, headers=dict(signed.headers.items()), method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()
    except urllib.error.URLError as err:
        return None, type(err.reason).__name__
    except OSError as err:
        return None, type(err).__name__


def _execute_api_service(ec2) -> dict:
    """The one Amazon-owned interface service whose name ends in execute-api, found by paging."""
    found, token = [], None
    while True:
        kwargs = {"Filters": [{"Name": "service-type", "Values": ["Interface"]}]}
        if token:
            kwargs["NextToken"] = token
        page = ec2.describe_vpc_endpoint_services(**kwargs)
        found += [d for d in page["ServiceDetails"]
                  if d["ServiceName"].endswith(".execute-api") and d["Owner"] == "amazon"]
        token = page.get("NextToken")
        if not token:
            break
    assert len(found) == 1, f"EC2 lists {len(found)} execute-api interface services, expected one"
    return found[0]


def _delete_endpoint(ec2, vpce_id: str) -> None:
    """Remove the interface endpoint and hold until EC2 no longer reports it, freeing its subnet."""
    ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce_id])
    deadline = time.monotonic() + 300.0
    while True:
        try:
            ends = ec2.describe_vpc_endpoints(VpcEndpointIds=[vpce_id])["VpcEndpoints"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
                return
            raise
        if not ends or ends[0]["State"].lower() == "deleted":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the endpoint is still {ends[0]['State']!r} after its delete")
        time.sleep(2.0)


def _mock_api(ctx, apigw, name: str, endpoint: dict, policy: str | None) -> str:
    """A REST API whose root GET answers a fixed MOCK body, deployed to the probe stage."""
    kwargs = {"name": name, "endpointConfiguration": endpoint, "tags": {"sim2real": CHECK}}
    if policy is not None:
        kwargs["policy"] = policy
    api_id = _paced(lambda: apigw.create_rest_api(**kwargs))["id"]
    ctx.on_cleanup(_teardown(lambda: _paced(lambda: apigw.delete_rest_api(restApiId=api_id)),
                             "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateRestApi returned an id of {len(api_id)} chars"
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="AWS_IAM")
    apigw.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": _SERVED})
    deployment_id = apigw.create_deployment(restApiId=api_id, stageName=_STAGE)["id"]
    stage = apigw.get_stage(restApiId=api_id, stageName=_STAGE)
    assert stage["deploymentId"] == deployment_id, (
        f"the {_STAGE!r} stage does not point at the deployment just created")
    return api_id


@tags("axis:negative-delivery", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A REST API created with endpoint type PRIVATE on the VPC's own execute-api endpoint is not
    served to a caller outside that VPC while a REGIONAL twin is; made REGIONAL, the same URL serves.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-private-api-create.html
    """
    ec2 = ctx.client("ec2")
    apigw = ctx.client("apigateway")

    service = _execute_api_service(ec2)
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in service["AvailabilityZones"])
    assert zones, f"no available zone hosts the endpoint service: {service['AvailabilityZones']!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.42.0.0/16", TagSpecifications=_ec2_tags("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.42.1.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=_ec2_tags("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    sg_id = ec2.create_security_group(GroupName=ctx.unique_name("sim2real-xsvc-pa-"),
                                      Description="sim2real private api endpoint", VpcId=vpc_id,
                                      TagSpecifications=_ec2_tags("security-group"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound"))
    vpce_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=vpc_id, ServiceName=service["ServiceName"],
        SubnetIds=[subnet_id], SecurityGroupIds=[sg_id], PrivateDnsEnabled=False,
        TagSpecifications=_ec2_tags("vpc-endpoint"))["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _delete_endpoint(ec2, vpce_id))
    assert re.fullmatch(r"vpce-[0-9a-f]{17}", vpce_id), f"CreateVpcEndpoint returned {len(vpce_id)} chars"
    _until(lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[vpce_id])["VpcEndpoints"][0]["State"],
           lambda s: s.lower() == "available", budget_s=_cap(ctx, 420.0), what="endpoint available")

    policy = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": ctx.account},
         "Action": "execute-api:Invoke", "Resource": "execute-api:/*",
         "Condition": {"StringEquals": {"aws:SourceVpce": vpce_id}}}]})
    regional_id = _mock_api(ctx, apigw, ctx.unique_name("sim2real-xsvc-pub-"),
                            {"types": ["REGIONAL"]}, None)
    private_id = _mock_api(ctx, apigw, ctx.unique_name("sim2real-xsvc-prv-"),
                           {"types": ["PRIVATE"], "vpcEndpointIds": [vpce_id]}, policy)

    conf = apigw.get_rest_api(restApiId=private_id)["endpointConfiguration"]
    assert (conf["types"], conf.get("vpcEndpointIds")) == (["PRIVATE"], [vpce_id]), (
        f"the private API reads back types {conf['types']!r} and "
        f"{len(conf.get('vpcEndpointIds') or [])} endpoint id(s)")

    served = _until(lambda: _signed_get(ctx, ctx.api_url(regional_id, _STAGE)),
                    lambda r: r[0] == 200, budget_s=_cap(ctx, 120.0), what="the REGIONAL stage serving")
    assert served == (200, _SERVED), f"the REGIONAL twin answered {served!r}"

    # Each private read follows a twin read that served, so the private stage had as long to go live.
    for _ in range(3):
        twin = _signed_get(ctx, ctx.api_url(regional_id, _STAGE))
        assert twin == (200, _SERVED), f"the REGIONAL twin stopped serving: {twin!r}"
        outside = _signed_get(ctx, ctx.api_url(private_id, _STAGE))
        assert outside == (None, "gaierror"), (
            f"outside its VPC the PRIVATE API's host should not resolve; the request got {outside!r}")

    apigw.update_rest_api(restApiId=private_id, patchOperations=[
        {"op": "replace", "path": "/endpointConfiguration/types/PRIVATE", "value": "REGIONAL"}])
    switched = _until(lambda: apigw.get_rest_api(restApiId=private_id)["endpointConfiguration"],
                      lambda c: c["types"] == ["REGIONAL"], budget_s=_cap(ctx, 120.0),
                      what="endpoint type REGIONAL")
    assert switched.get("vpcEndpointIds", []) == [], (
        f"the REGIONAL API still lists {len(switched['vpcEndpointIds'])} endpoint id(s)")
    apigw.create_deployment(restApiId=private_id, stageName=_STAGE)
    restored = _until(lambda: _signed_get(ctx, ctx.api_url(private_id, _STAGE)),
                      lambda r: r[0] == 200, budget_s=_cap(ctx, 300.0),
                      what="the switched API serving")
    assert restored == (200, _SERVED), f"once REGIONAL, the same API answered {restored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
