"""
Admin routes on a real database (see ctfd_stub):

- the cheat log (page, API, CSV) names accounts by team in team mode and by
  user in user mode: user 1 and team 1 are different accounts;
- the dry run answers "busy" and "Docker unreachable" like the player route
  (503), and 500 only for real failures, with the reason;
- deleting an instance stops it first, like an admin stop: a start in
  progress is beaten and removes its container and ports, a stop in progress
  is waited for, and a row whose container could not be stopped is kept;
- the audit entries of a deleted instance stay, also on databases whose audit
  table still has ON DELETE CASCADE on its instance reference.
"""
import csv
import io
import os
import threading
from datetime import datetime, timedelta

import pytest

pytest.importorskip('flask')
pytest.importorskip('flask_sqlalchemy')
pytest.importorskip('cryptography')

import ctfd_stub as stub  # noqa: E402

USER = 7
IMAGE = 'example/image:1'
ADMIN = '/admin/containers'


@pytest.fixture
def world(tmp_path):
    return stub.make_world(tmp_path, snapshot=False)


# ---------------------------------------------------------------------------
# Cheat log names


def cheat_world(tmp_path, mode, team_name='Team Alpha'):
    """Account 1 submitted account 2's flag. Ids of users and teams overlap."""
    world = stub.make_world(tmp_path, snapshot=False, config={'user_mode': mode})
    m = world.m

    def seed():
        world.db.session.add_all([
            m.Teams(id=1, name=team_name), m.Teams(id=2, name='Team Beta'),
            # user 1 / 2 are in the "wrong" teams, user 5 submitted for team 1
            m.Users(id=1, name='ursula', team_id=2), m.Users(id=2, name='viktor', team_id=1),
            m.Users(id=5, name='wanda', team_id=1),
            m.models.ContainerFlagAttempt(
                challenge_id=1, account_id=1, user_id=5 if mode == 'teams' else 1,
                submitted_flag_hash='ab' * 32, is_correct=False, is_cheating=True,
                flag_owner_account_id=2, ip_address='192.0.2.1'),
            m.models.ContainerFlagAttempt(  # both accounts deleted since
                challenge_id=1, account_id=5, user_id=5, submitted_flag_hash='cd' * 32,
                is_correct=False, is_cheating=True, flag_owner_account_id=88, ip_address='192.0.2.1',
                timestamp=datetime.utcnow() - timedelta(hours=1)),
        ])
        if mode == 'users':
            world.db.session.query(m.Users).filter_by(id=5).delete()
        world.db.session.commit()
    stub.in_app(world, seed)
    return world


NAMES = [('users', 'ursula', 'viktor'), ('teams', 'Team Alpha', 'Team Beta')]


@pytest.mark.parametrize('mode,submitter,owner', NAMES)
def test_cheat_api_names_the_accounts_of_the_mode(tmp_path, mode, submitter, owner):
    world = cheat_world(tmp_path, mode)
    first, gone = stub.call(world, 'GET', f'{ADMIN}/api/cheats').get_json()['cheats']
    assert (first['account_id'], first['account_name']) == (1, submitter)
    assert (first['flag_owner_account_id'], first['flag_owner_account_name']) == (2, owner)
    # Never the name of a user (or team) that happens to have the same id
    assert gone['account_name'] is None and gone['flag_owner_account_name'] is None


@pytest.mark.parametrize('mode,submitter,owner', NAMES)
def test_cheat_csv_names_the_accounts_of_the_mode(tmp_path, mode, submitter, owner):
    world = cheat_world(tmp_path, mode)
    text = stub.call(world, 'GET', f'{ADMIN}/cheats/export').get_data(as_text=True)
    first, gone = csv.DictReader(io.StringIO(text))
    assert (first['cheater_account_id'], first['cheater_account_name']) == ('1', submitter)
    assert (first['flag_owner_account_id'], first['flag_owner_account_name']) == ('2', owner)
    assert gone['cheater_account_name'] == '' and gone['flag_owner_account_name'] == ''


def test_cheat_csv_name_is_not_a_spreadsheet_formula(tmp_path):
    world = cheat_world(tmp_path, 'teams', team_name='=1+1')
    text = stub.call(world, 'GET', f'{ADMIN}/cheats/export').get_data(as_text=True)
    assert next(csv.DictReader(io.StringIO(text)))['cheater_account_name'] == "'=1+1"


@pytest.mark.parametrize('mode,submitter,owner', NAMES)
def test_cheat_page_names_the_accounts_of_the_mode(tmp_path, monkeypatch, mode, submitter, owner):
    jinja2 = pytest.importorskip('jinja2')
    world = cheat_world(tmp_path, mode)
    env = jinja2.Environment(autoescape=True, loader=jinja2.ChoiceLoader([
        jinja2.DictLoader({'container_base.html': '{% block panel %}{% endblock %}',
                           'config/container_status.html': ''}),
        jinja2.FileSystemLoader(os.path.join(stub.ROOT, 'templates'))]))
    env.globals['url_for'] = lambda endpoint, **kw: endpoint + ''.join(f'/{v}' for v in kw.values())
    monkeypatch.setattr(world.m.admin_routes, 'render_template',
                        lambda name, **ctx: env.get_template(name).render(**ctx))
    html = stub.call(world, 'GET', f'{ADMIN}/cheats').get_data(as_text=True)
    page = 'admin.teams_detail' if mode == 'teams' else 'admin.users_detail'
    cells = html.split('<tr>')[2]
    assert cells.index(owner) < cells.index(submitter)  # columns: owner, submitter
    assert f'{page}/2' in cells and f'{page}/1' in cells
    for other in {'ursula', 'viktor', 'Team Alpha', 'Team Beta'} - {submitter, owner}:
        assert other not in html
    gone = html.split('<tr>')[3]
    assert 'Account #5' in gone and 'Account #88' in gone


# ---------------------------------------------------------------------------
# Dry run


def dry_run(world):
    return stub.call(world, 'POST', f'{ADMIN}/api/challenges/1/test', user=USER)


def test_dry_run_busy_answers_503_like_the_player_route(world):
    world.service._provisions_in_flight = 100
    r = dry_run(world)
    assert r.status_code == 503
    assert r.get_json()['code'] == 'busy'
    assert r.headers['Retry-After'] == '3'


def test_dry_run_with_docker_unreachable_answers_503(world):
    world.docker.connected = False
    r = dry_run(world)
    assert r.status_code == 503
    assert r.get_json()['code'] == 'docker_unavailable'
    assert r.headers['Retry-After'] == '30'


def test_dry_run_failure_is_500_with_the_reason_for_the_admin(world):
    world.docker.missing_images.add(IMAGE)
    r = dry_run(world)
    assert r.status_code == 500
    assert IMAGE in r.get_json()['error']


# ---------------------------------------------------------------------------
# Delete


def request(world):
    return stub.call(world, 'POST', '/api/v1/containers/request', user=USER, body={'challenge_id': 1})


def instance_id(world):
    return stub.in_app(world, lambda: world.Instance.query.one().id)


def set_status(world, status, **values):
    def q():
        world.Instance.query.update(dict(values, status=status))
        world.db.session.commit()
    stub.in_app(world, q)


def delete_one(world, iid):
    r = stub.call(world, 'DELETE', f'{ADMIN}/api/instances/{iid}')
    return r.status_code, r.get_json()


def delete_bulk(world, iid):
    r = stub.call(world, 'POST', f'{ADMIN}/api/bulk-delete', body={'instance_ids': [str(iid)]})
    return r.status_code, r.get_json()


DELETES = [(delete_one, {'success': True}), (delete_bulk, {'success': True, 'deleted': 1})]
both_deletes = pytest.mark.parametrize('delete,ok', DELETES, ids=['delete', 'bulk'])


def paused_start(world):
    """A start that waits in its verification step: (runner, release)."""
    reached, release = threading.Event(), threading.Event()

    def hook(cid):
        reached.set()
        assert release.wait(10)
    world.docker.verify_hook = hook
    runner = stub.Runner(world, request, world)
    runner.start()
    assert reached.wait(10)
    return runner, release


@both_deletes
def test_deleting_a_starting_instance_leaves_no_container(world, delete, ok):
    runner, release = paused_start(world)
    try:
        assert delete(world, instance_id(world)) == (200, ok)
        assert stub.rows(world) == []
    finally:
        release.set()
    answer, error = runner.outcome()
    assert error is None
    # The player reads that it was stopped, not a server error
    assert (answer.status_code, answer.get_json()['code']) == (409, 'stopped')
    assert world.docker.live() == {}
    assert stub.port_locks(world) == []
    assert stub.rows(world) == []


@both_deletes
def test_deleting_an_instance_whose_start_then_fails(world, delete, ok):
    """The start's own failure handling meets a row that is gone."""
    runner, release = paused_start(world)
    with world.docker.lock:
        world.docker.containers.clear()
    try:
        assert delete(world, instance_id(world)) == (200, ok)
    finally:
        release.set()
    answer, error = runner.outcome()
    assert error is None
    assert (answer.status_code, answer.get_json()['code']) == (409, 'stopped')
    assert world.notifications.errors == []
    assert stub.port_locks(world) == []


@both_deletes
def test_deleting_a_running_instance_stops_it(world, delete, ok):
    assert request(world).status_code == 200
    assert delete(world, instance_id(world)) == (200, ok)
    assert world.docker.live() == {} and stub.rows(world) == []


@both_deletes
def test_deleting_a_pending_instance_goes_through_the_stop(world, delete, ok):
    assert request(world).status_code == 200
    set_status(world, 'pending')
    assert delete(world, instance_id(world)) == (200, ok)
    assert world.docker.live() == {} and stub.rows(world) == []


@both_deletes
def test_delete_waits_for_a_stop_in_progress(world, delete, ok):
    assert request(world).status_code == 200
    iid = instance_id(world)
    reached, release = threading.Event(), threading.Event()

    def hook(cid):
        reached.set()
        assert release.wait(10)
    world.docker.stop_hook = hook
    stopping = stub.Runner(world, stub.post, world, USER, '/api/v1/containers/stop', {'challenge_id': 1})
    stopping.start()
    assert reached.wait(10)
    deleting = stub.Runner(world, delete, world, iid)
    deleting.start()
    deleting.join(0.7)
    assert deleting.is_alive()  # the container still runs: the row stays
    assert len(stub.rows(world)) == 1
    release.set()
    assert deleting.outcome() == ((200, ok), None)
    assert stopping.outcome() == ((200, {'success': True}), None)
    assert len(world.docker.stop_calls) == 1
    assert world.docker.live() == {} and stub.rows(world) == []


@both_deletes
def test_delete_gives_up_on_a_stop_that_does_not_finish(world, monkeypatch, delete, ok):
    monkeypatch.setattr(world.m.container_service, 'DELETE_WAIT_SECONDS', 0.3)
    assert request(world).status_code == 200
    set_status(world, 'stopping', stopped_at=datetime.utcnow())
    status, body = delete(world, instance_id(world))
    assert status == 500 and body['error']
    assert len(stub.rows(world)) == 1


@both_deletes
def test_a_row_is_kept_while_its_container_cannot_be_stopped(world, delete, ok):
    assert request(world).status_code == 200
    iid = instance_id(world)
    world.docker.failing_stops = 1
    status, body = delete(world, iid)
    assert status == 500 and body['error']
    assert [r[1] for r in stub.rows(world)] == ['error'] and len(world.docker.live()) == 1
    # The row in 'error' still owns the container: deleting it stops it
    assert delete(world, iid) == (200, ok)
    assert world.docker.live() == {} and stub.rows(world) == []


@both_deletes
def test_deleting_a_stopped_row_stops_nothing(world, delete, ok):
    assert request(world).status_code == 200
    stub.post(world, USER, '/api/v1/containers/stop', {'challenge_id': 1})
    calls = list(world.docker.stop_calls)
    assert delete(world, instance_id(world)) == (200, ok)
    assert world.docker.stop_calls == calls and stub.rows(world) == []


def test_bulk_delete_removes_the_rest_when_one_cannot_be_stopped(world):
    for user in (USER, 8):
        assert stub.post(world, user, '/api/v1/containers/request', {'challenge_id': 1})[0] == 200
    ids = stub.in_app(world, lambda: [i.id for i in world.Instance.query.order_by(world.Instance.id).all()])
    world.docker.failing_stops = 1
    r = stub.call(world, 'POST', f'{ADMIN}/api/bulk-delete', body={'instance_ids': ids + [999]})
    assert r.status_code == 500
    assert r.get_json()['deleted'] == 1 and f'#{ids[0]}' in r.get_json()['error']
    assert len(stub.rows(world)) == 1 and len(world.docker.live()) == 1


# ---------------------------------------------------------------------------
# Audit entries outlive the instance row (old tables: ON DELETE CASCADE)

CREATED = ['instance_created', 'instance_started']


@pytest.fixture(params=['CASCADE', 'SET NULL'], ids=['old-table', 'new-table'])
def audit_world(tmp_path, request):
    return stub.make_world(tmp_path, snapshot=False, audit_on_delete=request.param)


def audit(world):
    """[(event, instance_id)] in the order they were written"""
    def q():
        return [(a.event_type, a.instance_id)
                for a in world.Audit.query.order_by(world.Audit.id).all()]
    return stub.in_app(world, q)


def detached(*events):
    return [(event, None) for event in events]


@pytest.mark.parametrize('delete,event', [(delete_one, 'instance_stopped_admin_delete'),
                                          (delete_bulk, 'instance_stopped_admin_bulk_delete')],
                         ids=['delete', 'bulk'])
def test_audit_entries_survive_an_admin_delete(audit_world, delete, event):
    world = audit_world
    assert request(world).status_code == 200
    assert stub.call(world, 'POST', '/api/v1/containers/request', user=8,
                     body={'challenge_id': 1}).status_code == 200
    first = stub.in_app(world, lambda: world.Instance.query.filter_by(account_id=USER).one().id)
    assert delete(world, first)[0] == 200
    assert [e for e, i in audit(world) if i is None] == CREATED + [event]
    # The other instance's entries still point at it
    assert [e for e, i in audit(world) if i is not None] == CREATED


@both_deletes
def test_a_row_that_is_kept_keeps_its_audit_entries_attached(audit_world, delete, ok):
    assert request(audit_world).status_code == 200
    iid = instance_id(audit_world)
    audit_world.docker.failing_stops = 1
    assert delete(audit_world, iid)[0] == 500
    assert audit(audit_world) == [(e, iid) for e in CREATED]


def test_audit_entries_survive_cleanup_solved(audit_world):
    assert request(audit_world).status_code == 200
    set_status(audit_world, 'solved')
    r = stub.call(audit_world, 'POST', f'{ADMIN}/api/bulk/cleanup-solved')
    assert r.get_json() == {'success': True, 'deleted': 1}
    assert stub.rows(audit_world) == [] and audit(audit_world) == detached(*CREATED)


def test_audit_entries_survive_the_old_row_cleanup(audit_world):
    assert request(audit_world).status_code == 200
    set_status(audit_world, 'stopped', stopped_at=datetime.utcnow() - timedelta(hours=25))
    stub.in_app(audit_world, audit_world.service.cleanup_old_instances)
    assert stub.rows(audit_world) == [] and audit(audit_world) == detached(*CREATED)


def test_audit_entries_survive_the_deletion_of_their_challenge(audit_world):
    world = audit_world
    kind = stub.plugin_init().ContainerChallengeType
    for challenge_id in (1, 2):
        assert stub.call(world, 'POST', '/api/v1/containers/request', user=6 + challenge_id,
                         body={'challenge_id': challenge_id}).status_code == 200

    stub.in_app(world, lambda: kind.delete(world.m.models.ContainerChallenge.query.get(1)))
    assert [r[2] for r in stub.rows(world)] == [2]
    assert [e for e, i in audit(world) if i is None] == CREATED
    assert [e for e, i in audit(world) if i is not None] == CREATED


def test_an_entry_written_after_the_row_was_deleted_is_kept(audit_world):
    """E.g. the 'started' entry of a start whose instance was deleted just then."""
    assert request(audit_world).status_code == 200
    iid = instance_id(audit_world)
    assert delete_one(audit_world, iid)[0] == 200
    stub.in_app(audit_world, lambda: audit_world.service._create_audit_log(
        'instance_started', instance_id=iid, challenge_id=1, account_id=USER))
    assert audit(audit_world)[-1] == ('instance_started', None)
