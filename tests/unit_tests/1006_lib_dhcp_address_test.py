"""Read and validate DHCP leases independently of ifconfig line order."""

from unittest import mock

import pytest

from iocage_lib import ioc_start


@pytest.mark.parametrize('output, lease', [
    (b'\tinet 10.0.0.0/31\n', '10.0.0.0/31'),
    (
        b'epair0b: flags=8843<UP> mtu 1500\n'
        b'\tdescription: caf\xe9\n'
        b'\tether 00:00:00:00:00:01\n'
        b'\tinet6 fe80::1%epair0b prefixlen 64 scopeid 0x1\n'
        b'\tinet 192.0.2.10/24 broadcast 192.0.2.255\n'
        b'\tinet 192.0.2.11/24 broadcast 192.0.2.255\n',
        '192.0.2.10/24',
    ),
])
@mock.patch('iocage_lib.ioc_common.logit')
@mock.patch('iocage_lib.ioc_stop.IOCStop')
@mock.patch('iocage_lib.ioc_start.su.check_output')
def test_dhcp_uses_first_ipv4_lease(check_output, stop, logit, output, lease):
    check_output.return_value = output
    start = ioc_start.IOCStart('test', '/jails/test', unit_test=True)
    start.conf = {'interfaces': 'vnet0:bridge0,vnet1:bridge1'}

    start._check_dhcp_address()

    check_output.assert_called_once_with([
        'jexec', 'ioc-test', 'ifconfig', '-f', 'addr:numeric,inet:cidr',
        'epair0b', 'inet'
    ])
    assert start.ip4_addr == lease.split('/')[0]
    stop.assert_not_called()
    assert logit.call_args.args[0]['level'] == 'INFO'
    assert lease in logit.call_args.args[0]['message']


@pytest.mark.parametrize('output', [
    b'\tinet 0.0.0.0/24\n',
    b'epair0b: flags=8843<UP>\n\tether 00:00:00:00:00:01\n',
    b'\tinet invalid/24\n',
    b'\tinet 192.0.2.1\xff/24\n',
    b'\tinet\n',
    ioc_start.su.CalledProcessError(1, 'ifconfig'),
])
@mock.patch('iocage_lib.ioc_common.logit', side_effect=RuntimeError)
@mock.patch('iocage_lib.ioc_stop.IOCStop')
@mock.patch('iocage_lib.ioc_start.su.check_output')
def test_dhcp_failure_stops_jail(check_output, stop, logit, output):
    if isinstance(output, Exception):
        check_output.side_effect = output
    else:
        check_output.return_value = output
    start = ioc_start.IOCStart('test', '/jails/test', unit_test=True)
    start.conf = {'interfaces': 'epair1b:bridge0'}

    with pytest.raises(RuntimeError):
        start._check_dhcp_address()

    stop.assert_called_once_with(
        'test', '/jails/test', force=True, silent=True
    )
    assert logit.call_args.args[0]['level'] == 'EXCEPTION'
