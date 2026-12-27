"""Maintained FreeBSD interfaces retain configured jail parameters."""

from unittest import mock

import pytest

from iocage_lib.ioc_json import IOCConfiguration
from iocage_lib.ioc_start import IOCStart


@pytest.mark.parametrize('enabled', [False, True])
def test_startup_preserves_current_jail_parameters(tmp_path, enabled):
    jail_path = tmp_path / 'jails' / 'test'
    jail_path.mkdir(parents=True)
    (jail_path / 'fstab').touch()
    start = IOCStart('test', str(jail_path), silent=True, unit_test=True)
    start.iocroot = str(tmp_path)
    with mock.patch.object(
        IOCConfiguration, 'get_mac_prefix', return_value='02ff60'
    ):
        start.conf = IOCConfiguration.retrieve_default_props()
    start.exec_fib = start.conf['exec_fib']
    start.conf['host_hostname'] = 'test'
    start.conf['exec_created'] = '/usr/local/bin/on-create'
    permissions = (
        'allow_mount_tmpfs', 'allow_mount_fdescfs', 'allow_mlock',
        'allow_mount_fusefs', 'allow_vmm', 'allow_nfsd'
    )
    for prop in permissions:
        start.conf[prop] = int(enabled)

    class ConfigurationReady(Exception):
        pass

    with (
        mock.patch('iocage_lib.ioc_list.IOCList') as jail_list,
        mock.patch('iocage_lib.ioc_common.get_host_gateways'),
        mock.patch('iocage_lib.ioc_fstab.IOCFstab') as fstab,
        mock.patch.object(start, '__check_dhcp_or_accept_rtadv__'),
        mock.patch('iocage_lib.ioc_common.generate_devfs_ruleset',
                   return_value=(False, '4', '1000')),
        mock.patch('iocage_lib.ioc_json.JailRuntimeConfiguration',
                   side_effect=ConfigurationReady) as runtime,
    ):
        jail_list.return_value.list_get_jid.return_value = (False, None)
        fstab.return_value.__validate_fstab__ = mock.Mock()
        with pytest.raises(ConfigurationReady):
            start.__start_jail__()

    parameters = runtime.call_args.args[1]
    assert 'mount.fdescfs=1' in parameters
    assert 'exec.created=/usr/local/bin/on-create' in parameters
    for prop in ('sysvmsg', 'sysvsem', 'sysvshm'):
        assert f'{prop}=new' in parameters
    for prop in permissions:
        parameter = prop.replace('_', '.') + '=1'
        assert (parameter in parameters) == enabled
