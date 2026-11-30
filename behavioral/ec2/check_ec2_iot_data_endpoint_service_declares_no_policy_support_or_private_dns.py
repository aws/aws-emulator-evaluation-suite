"""ec2-iot-data-endpoint-service-declares-no-policy-support-or-private-dns."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ec2-iot-data-endpoint-service-declares-no-policy-support-or-private-dns"
GROUP = "environment-fidelity"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The iot.data endpoint service declares NO endpoint-policy support and NO private DNS name,
    while ssm in the same DescribeVpcEndpointServices response declares both — a per-service
    capability difference, not a uniform catalogue default.
    """
    ec2 = ctx.client("ec2")
    iot_data = f"com.amazonaws.{ctx.region}.iot.data"
    ssm = f"com.amazonaws.{ctx.region}.ssm"

    found = _services(ec2, [iot_data, ssm])
    assert sorted(found) == sorted([iot_data, ssm]), (
        f"DescribeVpcEndpointServices returned {sorted(found)!r} for the two service names asked "
        f"for; both must exist in {ctx.region!r} for the comparison below to mean anything"
    )

    subject = found[iot_data]
    assert subject["VpcEndpointPolicySupported"] is False, (
        f"{iot_data} reports VpcEndpointPolicySupported="
        f"{subject['VpcEndpointPolicySupported']!r}; real AWS reports False, which is why an IoT "
        f"data-plane restriction cannot be written as an endpoint policy"
    )
    assert "PrivateDnsName" not in subject, (
        f"{iot_data} carries PrivateDnsName={subject.get('PrivateDnsName')!r}; the key must be "
        f"ABSENT — a materialized private DNS name would make PrivateDnsEnabled=True look legal"
    )
    assert subject.get("PrivateDnsNames") in (None, []), (
        f"{iot_data} carries PrivateDnsNames={subject.get('PrivateDnsNames')!r}, expected the key "
        f"to be absent or empty"
    )
    types = sorted(t["ServiceType"] for t in subject["ServiceType"])
    assert types == ["Interface"], (
        f"{iot_data} reports ServiceType {types!r}; the IoT data plane is reached through an "
        f"INTERFACE endpoint, not a gateway one"
    )
    ip_types = sorted(subject["SupportedIpAddressTypes"])
    assert ip_types == ["ipv4", "ipv6"], (
        f"{iot_data} reports SupportedIpAddressTypes {ip_types!r}, expected both address families "
        f"to be offered — the task's estate then PINS the endpoint to ipv4, which is a choice only "
        f"available because both are on offer"
    )
    zones = sorted(subject["AvailabilityZones"])
    assert len(zones) >= 2, (
        f"{iot_data} is offered in {zones!r}; an interface endpoint service is per-AZ and a "
        f"single-zone answer means the catalogue is not zone-aware"
    )

    # The differential barrier: a service in the SAME response that reports the opposite on both
    # flags. Without it, an emulator that hardcodes False/absent for every service would pass.
    control = found[ssm]
    assert control["VpcEndpointPolicySupported"] is True, (
        f"{ssm} reports VpcEndpointPolicySupported="
        f"{control['VpcEndpointPolicySupported']!r}; it must be True, otherwise the flag carries no "
        f"information and the assertion on {iot_data} proves nothing"
    )
    # Shape, not a host literal: the DNS suffix differs by partition and on an emulator.
    pdns = control.get("PrivateDnsName")
    assert isinstance(pdns, str) and pdns.startswith("ssm.") and ctx.region in pdns, (
        f"{ssm} reports PrivateDnsName={pdns!r}, expected an 'ssm.' host naming {ctx.region!r} "
        f"— the key is present here and absent on {iot_data}"
    )

    # A second Filters entry narrows the first rather than unioning with it: both names are
    # Interface-typed, so adding a Gateway filter must empty the result, and adding an Interface
    # filter must leave it untouched.
    gateway_narrowed = _services(ec2, [iot_data, ssm], service_types=["Gateway"])
    assert gateway_narrowed == {}, (
        f"service-name={[iot_data, ssm]!r} AND service-type=['Gateway'] returned "
        f"{sorted(gateway_narrowed)!r}; both names are Interface-typed so the Gateway filter must "
        f"narrow the service-name match to nothing, proving the two Filters entries AND together"
    )
    interface_narrowed = _services(ec2, [iot_data, ssm], service_types=["Interface"])
    assert sorted(interface_narrowed) == sorted([iot_data, ssm]), (
        f"service-name={[iot_data, ssm]!r} AND service-type=['Interface'] returned "
        f"{sorted(interface_narrowed)!r}; both names are Interface-typed so this filter must leave "
        f"the service-name match untouched"
    )


def _services(ec2, names: list[str], service_types: list[str] | None = None) -> dict:
    """ServiceDetail per requested name, paginated and filtered server-side.

    A server-side filter narrows the page without bounding it, so the token loop is still needed.
    An optional service-type filter is ANDed with the service-name one, not unioned.
    """
    out: dict = {}
    token = None
    filters = [{"Name": "service-name", "Values": names}]
    if service_types:
        filters.append({"Name": "service-type", "Values": service_types})
    while True:
        kwargs = {"Filters": filters, "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        resp = ec2.describe_vpc_endpoint_services(**kwargs)
        for detail in resp.get("ServiceDetails") or []:
            out[detail["ServiceName"]] = detail
        token = resp.get("NextToken")
        if not token:
            return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
