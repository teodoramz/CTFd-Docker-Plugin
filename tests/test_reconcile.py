"""
The reconcile job must never remove running instances because a listing
failed or missed them once.

Load test finding: while instances were being stopped, the job's container
listing failed with NotFound (docker-py inspects every listed container and
one had just been removed). The listing returned [] on any error, the job
read that as "no container is alive" and stopped every running instance.

These tests drive the real DockerService listing methods against a fake
Docker host that behaves like docker-py, and the real reconcile rules
(utils/reconcile.py), which services/container_service.py runs every minute.
"""
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from fake_docker import FakeDockerHost, docker_service_for, load_plugin_module, not_found

reconcile_mod = load_plugin_module('utils.reconcile')
MissingTracker = reconcile_mod.MissingTracker
reconcile = reconcile_mod.reconcile

NOW = datetime(2026, 12, 14, 8, 15, 57)
OLD = NOW - timedelta(minutes=10)


def instance(uuid, cid=None, status='running', started_at=OLD, container_ids=None):
    return SimpleNamespace(uuid=uuid, container_id=cid or f'c-{uuid}', status=status,
                           started_at=started_at, container_ids=container_ids)


class Recorder:
    def __init__(self):
        self.dead = []
        self.orphans = []
        self.networks = []

    def mark_dead(self, inst):
        self.dead.append(inst.uuid)

    def remove_container(self, container):
        self.orphans.append(container.id)
        container.stop(timeout=3)
        container.remove(force=True)

    def remove_network(self, network):
        self.networks.append(network.name)
        network.remove()


def run(service, instances, tracker, rec=None, now=NOW):
    """What ContainerService.reconcile_with_docker does, minus the database."""
    rec = rec or Recorder()
    listing = service.list_managed_containers()
    networks = service.list_managed_networks()
    result = reconcile(listing, instances, tracker,
                       container_exists=service.container_exists,
                       mark_dead=rec.mark_dead, remove_container=rec.remove_container,
                       now=now, networks=networks, remove_network=rec.remove_network)
    return result, rec


def classroom(host, count=50):
    instances = []
    for n in range(count):
        uuid = f'i{n:03d}'
        host.add(f'c-{uuid}', uuid)
        instances.append(instance(uuid))
    return instances


# --- the load test failure ----------------------------------------------------

def test_docker_py_listing_fails_when_a_container_vanishes_midway():
    """The call the plugin used to make raises NotFound (reproduces the bug's trigger)."""
    host = FakeDockerHost()
    classroom(host, 5)
    host.vanish_during_listing = ['c-i002']  # a player's stop lands mid-listing
    client = docker_service_for(host).client
    with pytest.raises(Exception) as err:
        client.containers.list(all=True, filters={'label': 'ctfd.managed=true'})
    assert 'No such container' in str(err.value)


def test_listing_that_raises_not_found_removes_nothing():
    host = FakeDockerHost()
    instances = classroom(host)
    host.list_error = not_found('404 Client Error: Not Found ("No such container: c-i007")')
    service = docker_service_for(host)
    tracker = MissingTracker()

    assert service.list_managed_containers() is None  # not []
    for _ in range(3):  # the job runs every minute
        result, rec = run(service, instances, tracker)
        assert result['skipped'] is True
        assert rec.dead == [] and rec.orphans == []
    assert len(host.containers) == 50
    assert host.removed == []


def test_container_removed_during_listing_is_skipped_not_fatal():
    host = FakeDockerHost()
    instances = classroom(host, 10)
    # i003 is being stopped by its player: row 'stopping', container vanishing
    instances[3].status = 'stopping'
    host.vanish_during_listing = ['c-i003']
    service = docker_service_for(host)
    result, rec = run(service, instances, MissingTracker())
    assert result['skipped'] is False
    assert rec.dead == [] and rec.orphans == []
    # one summary call: nothing is inspected, so nothing can vanish in between
    call = service.client.containers.calls[-1]
    assert call['sparse'] is True and call['ignore_removed'] is True
    assert call['all'] is True and call['filters'] == {'label': 'ctfd.managed=true'}
    assert len(host.containers) == 9


def test_inspecting_listing_with_ignore_removed_skips_the_vanished_container():
    """Should the listing ever inspect again, ignore_removed keeps the race harmless."""
    host = FakeDockerHost()
    classroom(host, 4)
    host.vanish_during_listing = ['c-i001']
    client = docker_service_for(host).client
    listed = client.containers.list(all=True, filters={'label': 'ctfd.managed=true'},
                                    ignore_removed=True)
    assert sorted(c.id for c in listed) == ['c-i000', 'c-i002', 'c-i003']


# --- one missing observation is never enough ------------------------------------

def test_empty_listing_twice_but_containers_exist_by_id_removes_nothing():
    host = FakeDockerHost()
    instances = classroom(host)
    host.hide_from_listing = set(host.containers)  # a listing that comes back empty
    service = docker_service_for(host)
    tracker = MissingTracker()

    first, rec = run(service, instances, tracker)
    assert rec.dead == [] and len(first['suspected']) == 50
    second, rec = run(service, instances, tracker, rec)
    assert rec.dead == []  # looked up by id: all still there
    assert len(host.containers) == 50


def test_really_dead_container_is_marked_after_two_listings():
    host = FakeDockerHost()
    instances = classroom(host, 3)
    del host.containers['c-i001']  # crashed, auto-removed
    service = docker_service_for(host)
    tracker = MissingTracker()

    first, rec = run(service, instances, tracker)
    assert rec.dead == [] and first['suspected'] == ['i001']
    second, rec = run(service, instances, tracker, rec)
    assert rec.dead == ['i001']
    assert host.removed == []  # the others were not touched


def test_failed_listing_between_two_misses_neither_confirms_nor_resets():
    host = FakeDockerHost()
    instances = classroom(host, 2)
    del host.containers['c-i000']
    service = docker_service_for(host)
    tracker = MissingTracker()

    run(service, instances, tracker)
    host.list_error = not_found('gone')
    result, rec = run(service, instances, tracker)
    assert result['skipped'] and rec.dead == []
    host.list_error = None
    result, rec = run(service, instances, tracker)
    assert rec.dead == ['i000']


def test_instance_seen_again_starts_over():
    tracker = MissingTracker()
    assert tracker.observe(['a']) == set()
    assert tracker.observe([]) == set()       # listed again
    assert tracker.observe(['a']) == set()    # a new first miss
    assert tracker.observe(['a']) == {'a'}


def test_lookup_that_cannot_answer_decides_nothing():
    host = FakeDockerHost()
    instances = classroom(host, 2)
    del host.containers['c-i000']
    service = docker_service_for(host)
    tracker = MissingTracker()
    run(service, instances, tracker)
    host.lookup_error = ConnectionError('ssh channel closed')
    result, rec = run(service, instances, tracker)
    assert rec.dead == [] and 'i000' in result['suspected']
    host.lookup_error = None
    result, rec = run(service, instances, tracker)
    assert rec.dead == ['i000']


def test_compose_instance_needs_every_service():
    host = FakeDockerHost()
    host.add('web', 'cmp', **{'ctfd.service': 'web'})
    host.add('db', 'cmp', **{'ctfd.service': 'db'})
    inst = instance('cmp', cid='web', container_ids=['web', 'db'])
    service = docker_service_for(host)
    tracker = MissingTracker()
    del host.containers['db']
    run(service, [inst], tracker)
    result, rec = run(service, [inst], tracker)
    assert rec.dead == ['cmp']


def test_recently_started_instances_are_not_judged():
    host = FakeDockerHost()
    fresh = instance('new', started_at=NOW - timedelta(seconds=20))
    service = docker_service_for(host)
    tracker = MissingTracker()
    for _ in range(3):
        result, rec = run(service, [fresh], tracker)
        assert rec.dead == [] and result['suspected'] == []


# --- orphans and ownership -------------------------------------------------------

def test_orphans_are_removed_but_active_instances_keep_their_containers():
    host = FakeDockerHost()
    for uuid in ('run', 'prov', 'stop', 'pend', 'gone'):
        host.add(f'c-{uuid}', uuid)
    instances = [instance('run'), instance('prov', status='provisioning', started_at=None),
                 instance('stop', status='stopping'), instance('pend', status='pending', started_at=None)]
    host.networks = {'ctfd-inst-run': {'ctfd.managed': 'true', 'ctfd.instance_uuid': 'run'},
                     'ctfd-inst-gone': {'ctfd.managed': 'true', 'ctfd.instance_uuid': 'gone'}}
    result, rec = run(docker_service_for(host), instances, MissingTracker())
    assert rec.orphans == ['c-gone']
    assert rec.networks == ['ctfd-inst-gone']
    assert sorted(host.containers) == ['c-pend', 'c-prov', 'c-run', 'c-stop']


def test_network_listing_failure_skips_only_the_networks():
    host = FakeDockerHost()
    host.add('c-gone', 'gone')
    host.networks = {'ctfd-inst-gone': {'ctfd.managed': 'true', 'ctfd.instance_uuid': 'gone'}}
    host.network_error = ConnectionError('ssh channel closed')
    service = docker_service_for(host)
    assert service.list_managed_networks() is None
    result, rec = run(service, [], MissingTracker())
    assert rec.orphans == ['c-gone'] and rec.networks == []
    assert 'ctfd-inst-gone' in host.networks


def test_other_deployments_are_never_touched():
    host = FakeDockerHost()
    host.add('c-theirs', 'theirs', deployment='other')
    host.add('c-legacy', 'legacy', deployment=None)  # created before the label existed
    service = docker_service_for(host, deployment_id='dep1')
    listed = sorted(c.id for c in service.list_managed_containers())
    assert listed == ['c-legacy']
    result, rec = run(service, [], MissingTracker())
    assert rec.orphans == ['c-legacy']
    assert 'c-theirs' in host.containers


def test_labels_of_sparse_and_inspected_models():
    labels = {'ctfd.instance_uuid': 'x'}
    sparse = SimpleNamespace(attrs={'Id': '1', 'Labels': labels})
    full = SimpleNamespace(attrs={'Id': '1', 'Config': {'Labels': labels}})
    assert reconcile_mod.container_labels(sparse) == labels
    assert reconcile_mod.container_labels(full) == labels
    assert reconcile_mod.container_labels(SimpleNamespace(attrs={})) == {}


def test_unconnected_docker_lists_nothing_as_none():
    host = FakeDockerHost()
    service = docker_service_for(host)
    service.client = None
    service._backoff.failed()  # no reconnect attempt right now
    assert service.list_managed_containers() is None
    assert service.list_managed_networks() is None
