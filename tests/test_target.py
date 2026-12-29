"""Endpoint guards: real AWS is refused; only this machine and private addresses are local; a
URL no parser reads names no AWS host."""

import pytest

from fidelity_tests_runner.behavioral.context import FIXED_CREDS, Context
from fidelity_tests_runner.target import (
    EndpointRefused,
    RealAwsRefused,
    is_local_host,
    is_private_address,
    names_aws_host,
    refuse_real_aws,
    require_loopback,
    under_partition,
)

EMULATOR = "https://127.0.0.1:4566"
NOT_LOOPBACK = (
    "https://52.94.236.248",
    "http://169.254.169.254",
    "http://10.0.0.5:4566",
    "https://emulator.example.com:4566",
)
LOOPBACK = ("http://127.0.0.1:4566", "https://localhost:4566", "http://[::1]:4566")


@pytest.mark.parametrize(
    "url",
    [
        "https://sqs.us-west-2.amazonaws.com",
        "https://s3.cn-north-1.amazonaws.com.cn",
        "https://sts.us-east-1.api.aws",
        "https://d111111abcdef8.cloudfront.net",
        "https://abc.lambda-url.us-west-2.on.aws",
        "https://SQS.US-WEST-2.AMAZONAWS.COM.",
    ],
)
def test_a_real_aws_endpoint_is_refused(url):
    assert names_aws_host(url)
    with pytest.raises(RealAwsRefused):
        refuse_real_aws(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://sqs.us-west-2.amazonaws.com.evil.example",
        "https://xamazonaws.com",
        "https://notcloudfront.net",
        "https://amazonaws.com..example",
        EMULATOR,
    ],
)
def test_a_lookalike_host_is_not_aws(url):
    assert not names_aws_host(url)
    refuse_real_aws(url)


@pytest.mark.parametrize("url", ["http://[::1", "https://[not-v6/x", "http://a]b:1"])
def test_a_url_with_an_unbalanced_bracket_names_no_aws_host(url):
    assert not names_aws_host(url)


def test_a_partition_suffix_is_matched_on_whole_labels():
    assert under_partition("bucket.s3.us-west-2.amazonaws.com")
    assert not under_partition("amazonaws.com.evil.example")
    assert not under_partition("xamazonaws.com")
    assert not under_partition("")


@pytest.mark.parametrize(
    ("address", "private"),
    [
        ("10.1.2.3", True),
        ("192.168.0.1", True),
        ("127.0.0.1", True),
        ("::1", True),
        ("fd12:3456::1", True),
        ("::ffff:10.0.0.1", True),
        ("[::ffff:192.168.1.1]", True),
        ("169.254.169.254", False),
        ("fd00:ec2::254", False),
        ("8.8.8.8", False),
        ("::ffff:8.8.8.8", False),
        ("example.com", False),
    ],
)
def test_one_private_address_check_for_v4_v6_and_mapped(address, private):
    assert is_private_address(address) is private


@pytest.mark.parametrize(
    ("host", "local"),
    [
        ("127.0.0.1", True),
        ("localhost", True),
        ("10.0.0.5", True),
        ("fd12::5", True),
        ("::ffff:10.0.0.5", True),
        ("bkt.s3.us-west-2.127.0.0.1", True),
        ("169.254.169.254", False),
        ("sqs.us-west-2.amazonaws.com", False),
        ("203.0.113.9", False),
    ],
)
def test_a_test_reaches_only_local_and_private_hosts(host, local):
    assert is_local_host(host, EMULATOR) is local


@pytest.mark.parametrize("endpoint", NOT_LOOPBACK)
def test_a_non_loopback_endpoint_is_refused(endpoint):
    with pytest.raises(EndpointRefused, match="loopback"):
        require_loopback(endpoint)
    with pytest.raises(EndpointRefused, match="loopback"):
        Context(endpoint, creds=FIXED_CREDS)


@pytest.mark.parametrize(
    "endpoint", ["https://sts.us-west-2.amazonaws.com", "https://abc.lambda-url.us-west-2.on.aws"]
)
def test_an_aws_endpoint_is_refused_as_real_aws(endpoint):
    with pytest.raises(RealAwsRefused, match="emulator only"):
        require_loopback(endpoint)


@pytest.mark.parametrize("endpoint", LOOPBACK)
def test_a_loopback_endpoint_is_accepted(endpoint):
    require_loopback(endpoint)
    assert Context(endpoint, creds=FIXED_CREDS).client("sqs")


def test_partition_tables_come_from_botocore():
    from fidelity_tests_runner.target import (
        endpoint_prefixes,
        partition_region_patterns,
        partition_suffixes,
    )

    assert {"amazonaws.com", "api.aws", "amazonaws.com.cn"} <= set(partition_suffixes())
    assert any(r.fullmatch("us-west-2") for r in partition_region_patterns())
    assert {"sqs", "s3", "dynamodb"} <= endpoint_prefixes()
