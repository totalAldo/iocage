"""Long fstab destinations keep the jail root prefix."""

from unittest import mock

from iocage_lib.iocage import IOCage


def test_fstab_accepts_long_destination_without_warning(tmp_path):
    jail = tmp_path / 'jails' / 'example'
    jail.mkdir(parents=True)
    callback = mock.Mock()
    iocage = IOCage('example', activate=True, callback=callback)
    iocage.iocroot = str(tmp_path)
    destination = '/mnt/' + 'a' * 100

    with mock.patch('iocage_lib.ioc_fstab.IOCFstab') as fstab:
        iocage.fstab('add', '/source', destination, 'nullfs', 'ro', '0', '0',
                     add_path=True)

    assert fstab.call_args.args[3] == f'{jail}/root{destination}'
    callback.assert_not_called()
