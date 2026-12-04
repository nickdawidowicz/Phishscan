import pytest
from phishscan.net import UnsafeTarget, assert_public


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "10.0.0.1", "169.254.169.254"])
def test_blocks_private(host):
    with pytest.raises(UnsafeTarget):
        assert_public(host)
