"""
The plugin's lifecycle code (services/container_service.py, routes/user.py)
running on a real database, without CTFd or Docker.

- A stand-in ``CTFd`` package: ``CTFd.models.db`` is a real Flask-SQLAlchemy
  object with the CTFd tables the plugin uses (challenges, solves),
  ``get_config``, the current user (header ``X-Test-User``), CTFd's
  decorators (no-ops) and ``cache`` (a thread-safe FakeRedis, or None).
- Each test app gets its own SQLite file. Two threads with their own app
  context use two sessions on two connections, so requests really run
  concurrently against one database.
- ``snapshot=True`` makes SQLite behave like MariaDB/MySQL under REPEATABLE
  READ for reads: WAL mode and an explicit BEGIN when SQLAlchemy starts a
  transaction, so every read of a transaction sees the snapshot taken at its
  first read. (With pysqlite's default, reads see every commit at once.)
- A fake Docker host that records containers and lets a test pause a start
  in the middle (``docker.verify_hook``).

Needs Flask, Flask-SQLAlchemy, SQLAlchemy and cryptography (CTFd's own
dependencies); the tests that use it are skipped when they are missing.
"""
import importlib
import importlib.util
import os
import sys
import threading
import types
import uuid as uuid_lib
from types import SimpleNamespace

from fake_docker import _stub_docker, _stub_requests
from fake_redis import FakeRedis

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = 'containers_plugin_db'

_state = SimpleNamespace(installed=False, modules=None, redis=None, config={})


class ThreadSafeRedis(FakeRedis):
    """FakeRedis with one lock around every call (SET NX must be atomic)."""

    def __init__(self, clock=None):
        super().__init__(clock)
        self._mutex = threading.RLock()

    def __getattribute__(self, name):
        attr = super().__getattribute__(name)
        if name.startswith('_') or not callable(attr) or name == 'pipeline':
            return attr
        mutex = super().__getattribute__('_mutex')

        def locked(*args, **kwargs):
            with mutex:
                return attr(*args, **kwargs)
        return locked


def _module(name, **attrs):
    mod = types.ModuleType(name)
    mod.__dict__.update(attrs)
    sys.modules[name] = mod
    return mod


def _identity(f):
    return f


def _current_user():
    from flask import g, has_request_context, request
    if not has_request_context():
        return None
    if not hasattr(g, 'stub_user'):
        uid = request.headers.get('X-Test-User')
        team = request.headers.get('X-Test-Team')  # team mode: the user's team
        g.stub_user = SimpleNamespace(id=int(uid), team_id=int(team) if team else None,
                                      name=f'user{uid}') if uid else None
    return g.stub_user


def _install():
    """Stand-in CTFd modules and the plugin imported as package PACKAGE (once per process)."""
    if _state.installed:
        return _state.modules
    from flask_sqlalchemy import SQLAlchemy

    _stub_docker()
    _stub_requests()
    db = SQLAlchemy()

    class Challenges(db.Model):
        __tablename__ = 'challenges'
        id = db.Column(db.Integer, primary_key=True)
        name = db.Column(db.String(80))
        description = db.Column(db.Text)
        attribution = db.Column(db.Text)
        connection_info = db.Column(db.Text)
        next_id = db.Column(db.Integer)
        max_attempts = db.Column(db.Integer, default=0)
        value = db.Column(db.Integer)
        category = db.Column(db.String(80))
        type = db.Column(db.String(80))
        state = db.Column(db.String(80), nullable=False, default='visible')
        logic = db.Column(db.String(80), nullable=False, default='any')
        initial = db.Column(db.Integer)
        minimum = db.Column(db.Integer)
        decay = db.Column(db.Integer)
        position = db.Column(db.Integer, nullable=False, default=0)
        function = db.Column(db.String(32), default='static')
        requirements = db.Column(db.JSON)
        __mapper_args__ = {'polymorphic_identity': 'standard', 'polymorphic_on': type}

    class Solves(db.Model):
        __tablename__ = 'solves'
        id = db.Column(db.Integer, primary_key=True)
        challenge_id = db.Column(db.Integer)
        account_id = db.Column(db.Integer)

    class Users(db.Model):
        __tablename__ = 'users'
        id = db.Column(db.Integer, primary_key=True)
        name = db.Column(db.String(128))
        team_id = db.Column(db.Integer)

    class Teams(db.Model):
        __tablename__ = 'teams'
        id = db.Column(db.Integer, primary_key=True)
        name = db.Column(db.String(128))

    def get_config(key, default=None):
        return _state.config.get(key, default)

    _module('CTFd', __path__=[])
    _module('CTFd.models', db=db, Challenges=Challenges, Solves=Solves, Users=Users, Teams=Teams)
    _module('CTFd.utils', __path__=[], get_config=get_config)
    _module('CTFd.utils.user', get_current_user=_current_user, get_current_user_attrs=_current_user,
            get_ip=lambda *a, **k: '127.0.0.1', is_admin=lambda: False)
    _module('CTFd.utils.decorators', authed_only=_identity, during_ctf_time_only=_identity,
            require_verified_emails=_identity, admins_only=_identity)
    _module('CTFd.utils.config', __path__=[])
    _module('CTFd.utils.config.visibility', challenges_visible=lambda: True)
    _module('CTFd.utils.security', __path__=[])
    _module('CTFd.utils.security.auth', generate_nonce=lambda: 'nonce')
    cache = SimpleNamespace(cache=SimpleNamespace(_write_client=None))
    _module('CTFd.cache', cache=cache)

    package = types.ModuleType(PACKAGE)
    package.__path__ = [ROOT]
    package.redis_expiration_service = None
    sys.modules[PACKAGE] = package
    for sub in ('services', 'routes'):
        # Their __init__ imports every service / blueprint: load modules one by one
        stub = types.ModuleType(f'{PACKAGE}.{sub}')
        stub.__path__ = [os.path.join(ROOT, sub)]
        sys.modules[f'{PACKAGE}.{sub}'] = stub

    models = importlib.import_module(f'{PACKAGE}.models')
    mods = SimpleNamespace(
        db=db, Challenges=Challenges, Solves=Solves, Users=Users, Teams=Teams, cache=cache,
        package=package, models=models,
        container_service=importlib.import_module(f'{PACKAGE}.services.container_service'),
        flag_service=importlib.import_module(f'{PACKAGE}.services.flag_service'),
        anticheat_service=importlib.import_module(f'{PACKAGE}.services.anticheat_service'),
        port_manager=importlib.import_module(f'{PACKAGE}.services.port_manager'),
        user_routes=importlib.import_module(f'{PACKAGE}.routes.user'),
        admin_routes=importlib.import_module(f'{PACKAGE}.routes.admin'),
        errors=importlib.import_module(f'{PACKAGE}.utils.errors'),
        ratelimit=importlib.import_module(f'{PACKAGE}.utils.ratelimit'),
    )
    _state.modules = mods
    _state.installed = True
    return mods


def plugin_init():
    """
    The plugin's __init__.py (the challenge type: create / update) as a
    module, on the stand-in CTFd. It is loaded next to the package made by
    _install(), whose services and routes it finds under their names.
    """
    name = f'{PACKAGE}.plugin_init'
    if name in sys.modules:
        return sys.modules[name]
    m = _install()

    class BaseChallenge:
        @classmethod
        def delete(cls, challenge):
            # CTFd's order: bulk deletes, one commit at the end
            challenge_id = challenge.id
            m.Solves.query.filter_by(challenge_id=challenge_id).delete()
            m.Challenges.query.filter_by(id=challenge_id).delete()
            cls.challenge_model.query.filter_by(id=challenge_id).delete()
            m.db.session.commit()

    _module('CTFd.plugins', __path__=[], register_plugin_assets_directory=None, register_plugin_script=None)
    _module('CTFd.plugins.challenges', CHALLENGE_CLASSES={}, BaseChallenge=BaseChallenge)
    _module('CTFd.utils.modes', get_model=lambda: m.Users)
    _module('CTFd.exceptions', __path__=[])
    _module('CTFd.exceptions.challenges',
            ChallengeCreateException=type('ChallengeCreateException', (Exception,), {}),
            ChallengeUpdateException=type('ChallengeUpdateException', (Exception,), {}))
    services = sys.modules[f'{PACKAGE}.services']
    for service in ('DockerService', 'FlagService', 'ContainerService', 'AntiCheatService',
                    'PortManager', 'NotificationService'):
        setattr(services, service, None)
    routes = sys.modules[f'{PACKAGE}.routes']
    routes.user_bp, routes.admin_bp = m.user_routes.user_bp, m.admin_routes.admin_bp

    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, '__init__.py'))
    module = importlib.util.module_from_spec(spec)
    module.__package__ = PACKAGE  # its relative imports are the package's
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class LifecycleDocker:
    """
    Docker host stand-in for ContainerService: containers are recorded, a
    start can be paused in its verification step (``verify_hook(cid)``) and
    a stop in ``stop_hook(cid)``. Knobs: ``connected`` (False: the host is
    unreachable), ``missing_images`` (creating a container from one fails
    like DockerService does when the image is not on the host) and
    ``failing_stops`` (that many stops fail; the container keeps running).
    """

    base_url = 'fake://docker'
    last_error = None

    def __init__(self):
        self.lock = threading.Lock()
        self.containers = {}  # id -> labels
        self.created = []
        self.stop_calls = []
        self.verify_hook = None
        self.stop_hook = None
        self.connected = True
        self.missing_images = set()
        self.failing_stops = 0

    def is_connected(self):
        return self.connected

    def unavailable_error(self):
        return _state.modules.errors.DockerUnavailable(
            'The challenge server cannot be reached right now - please try again in a minute')

    def create_network(self, **kwargs):
        return True

    def remove_network(self, name):
        return True

    def get_container_logs(self, container_id, tail=100):
        return ''

    def create_container(self, **kwargs):
        if kwargs.get('image') in self.missing_images:
            raise _state.modules.errors.ImageNotAvailable(kwargs['image'])
        cid = uuid_lib.uuid4().hex + uuid_lib.uuid4().hex
        with self.lock:
            self.containers[cid] = dict(kwargs.get('labels') or {})
            self.created.append(cid)
        return {'container_id': cid}

    def verify_container_startup(self, container_id, *args, **kwargs):
        if self.verify_hook:
            self.verify_hook(container_id)
        with self.lock:
            alive = container_id in self.containers
        return (True, '') if alive else (False, 'container exited immediately and was auto-removed')

    def verify_containers_startup(self, container_ids, *args, **kwargs):
        for cid in container_ids:
            ok, detail = self.verify_container_startup(cid)
            if not ok:
                return ok, detail
        return True, ''

    def stop_container(self, container_id):
        if self.stop_hook:
            self.stop_hook(container_id)
        with self.lock:
            self.stop_calls.append(container_id)
            if self.failing_stops > 0:
                self.failing_stops -= 1
                return False
            self.containers.pop(container_id, None)
        return True

    def container_exists(self, container_id):
        with self.lock:
            return container_id in self.containers

    def live(self):
        with self.lock:
            return dict(self.containers)


class Notifications:
    """Records the Discord alerts the plugin sends."""

    def __init__(self):
        self.errors = []

    def notify_error(self, operation, error_msg):
        self.errors.append((operation, error_msg))

    def notify_infra(self, *args, **kwargs):
        pass

    def notify_cheat(self, *args, **kwargs):
        pass


class Expiry:
    """Records what the plugin asks of the Redis expiry service."""

    def __init__(self):
        self.scheduled = {}
        self.cancelled = []

    def schedule_expiration(self, uuid, seconds):
        self.scheduled[uuid] = seconds

    def cancel_expiration(self, uuid):
        self.cancelled.append(uuid)
        self.scheduled.pop(uuid, None)

    def extend_expiration(self, uuid, seconds):
        self.scheduled[uuid] = self.scheduled.get(uuid, 0) + seconds


def _recreate_audit_table(db, table, on_delete):
    from sqlalchemy import text
    from sqlalchemy.schema import CreateTable
    ddl = str(CreateTable(table).compile(db.engine))
    assert 'ON DELETE SET NULL' in ddl
    with db.engine.begin() as conn:
        conn.execute(text(f'DROP TABLE {table.name}'))
        conn.execute(text(ddl.replace('ON DELETE SET NULL', f'ON DELETE {on_delete}')))


def make_world(tmp_path, snapshot=True, redis=True, config=None, audit_on_delete=None):
    """
    A Flask app on a fresh SQLite file with the plugin's tables, a
    ContainerService on a fake Docker host, the player blueprint, one
    container challenge per entry of ``challenges`` (ids 1 and 2).

    ``audit_on_delete`` ('CASCADE' or 'SET NULL') switches SQLite's foreign
    keys on and creates the audit table with that rule on its instance
    reference: CASCADE is what databases of older versions still have.
    """
    from flask import Flask
    from sqlalchemy import event

    m = _install()
    db = m.db
    _state.config = {'user_mode': 'users'}
    _state.config.update(config or {})
    redis_client = ThreadSafeRedis() if redis else None
    m.cache.cache._write_client = redis_client
    expiry = Expiry()
    m.package.redis_expiration_service = expiry

    app = Flask(f'world{uuid_lib.uuid4().hex[:6]}')
    path = os.path.join(str(tmp_path), 'ctfd.db')
    app.config.update(
        SQLALCHEMY_DATABASE_URI=f'sqlite:///{path}',
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SQLALCHEMY_ENGINE_OPTIONS={'connect_args': {'check_same_thread': False, 'timeout': 30}},
        TESTING=True,
    )
    db.init_app(app)

    with app.app_context():
        engine = db.engine

        @event.listens_for(engine, 'connect')
        def on_connect(dbapi_connection, record):
            cur = dbapi_connection.cursor()
            cur.execute('PRAGMA journal_mode=WAL')
            cur.execute('PRAGMA busy_timeout=30000')
            if audit_on_delete:
                cur.execute('PRAGMA foreign_keys=ON')
            cur.close()
            if snapshot:
                # BEGIN is sent by the listener below, at the first statement
                dbapi_connection.isolation_level = None

        if snapshot:
            @event.listens_for(engine, 'begin')
            def on_begin(conn):
                conn.exec_driver_sql('BEGIN')

        engine.dispose()
        db.create_all()
        if audit_on_delete:
            _recreate_audit_table(db, m.models.ContainerAuditLog.__table__, audit_on_delete)

        Config = m.models.ContainerConfig
        for key, value in {'port_range_start': '30000', 'port_range_end': '30099',
                           'container_max_concurrent_count': '1', 'max_concurrent_provisions': '4',
                           'default_timeout': '45', 'connection_host': 'play.example.org',
                           'allow_start_after_solve': 'true'}.items():
            Config.set(key, value)

        Challenge = m.models.ContainerChallenge
        for name in ('Log Hunter', 'Grep Master', 'Under the Hood'):
            db.session.add(Challenge(
                name=name, category='Linux', value=100, state='visible', type='container',
                image='example/image:1', port_spec='terminal:7681:http, ssh:22:ssh', internal_port=7681,
                ssh_username='ctf', container_connection_type='http', flag_mode='random',
                flag_prefix='CTF{', flag_suffix='}', random_flag_length=8, description='x'))
        db.session.commit()

    docker = LifecycleDocker()
    flag_service = None
    with app.app_context():
        flag_service = m.flag_service.FlagService()
    ports = m.port_manager.PortManager(30000, 30099)
    notifications = Notifications()
    service = m.container_service.ContainerService(docker, flag_service, ports, notifications)
    anticheat = m.anticheat_service.AntiCheatService(flag_service)
    m.user_routes.set_services(service, flag_service, None)
    m.user_routes._memory_counter = m.ratelimit.MemoryCounter()  # rate limits without Redis
    m.admin_routes.set_services(docker, service, anticheat, flag_service)
    if 'containers_user' not in app.blueprints:
        app.register_blueprint(m.user_routes.user_bp)
    if 'containers_admin' not in app.blueprints:
        app.register_blueprint(m.admin_routes.admin_bp)

    return SimpleNamespace(app=app, db=db, m=m, docker=docker, service=service, redis=redis_client,
                           expiry=expiry, Instance=m.models.ContainerInstance, Flag=m.models.ContainerFlag,
                           Audit=m.models.ContainerAuditLog, snapshot=snapshot,
                           notifications=notifications)


def in_app(world, fn, *args, **kwargs):
    """Run fn in a new app context of the world (own session, own connection)."""
    with world.app.app_context():
        try:
            return fn(*args, **kwargs)
        finally:
            world.db.session.remove()


class Runner(threading.Thread):
    """A thread that runs fn in its own app context and keeps its result or exception."""

    def __init__(self, world, fn, *args, name=None, **kwargs):
        super().__init__(name=name, daemon=True)
        self.world, self.fn, self.args, self.kwargs = world, fn, args, kwargs
        self.result = None
        self.error = None

    def run(self):
        try:
            self.result = in_app(self.world, self.fn, *self.args, **self.kwargs)
        except BaseException as e:  # noqa - reported to the test
            self.error = e

    def run_now(self):
        """Run to the end in its own thread, from inside another request; the exception or None."""
        self.start()
        return self.outcome()[1]

    def outcome(self, timeout=30):
        self.join(timeout)
        assert not self.is_alive(), f'{self.name} did not finish'
        return self.result, self.error


def _headers(user, team):
    headers = {'X-Test-User': str(user)}
    if team is not None:
        headers['X-Test-Team'] = str(team)
    return headers


def post(world, user, path, body, team=None):
    """A player request through the real blueprint (own app and request context)."""
    with world.app.test_client() as client:
        r = client.post(path, json=body, headers=_headers(user, team))
        return r.status_code, r.get_json()


def call(world, method, path, user=1, team=None, body=None):
    """Any request (player or admin route); returns the full test response."""
    with world.app.test_client() as client:
        kwargs = {'headers': _headers(user, team)}
        if method != 'GET':
            kwargs['json'] = body if body is not None else {}
        return client.open(path, method=method, **kwargs)


def rows(world, **filters):
    def q():
        return [(i.uuid, i.status, i.challenge_id, i.container_id)
                for i in world.Instance.query.filter_by(**filters).order_by(world.Instance.id).all()]
    return in_app(world, q)


def flags(world, uuid):
    def q():
        inst = world.Instance.query.filter_by(uuid=uuid).one()
        return [f.flag_status for f in world.Flag.query.filter_by(instance_id=inst.id).all()]
    return in_app(world, q)


def stop_events(world, uuid):
    def q():
        inst = world.Instance.query.filter_by(uuid=uuid).one()
        return sorted(a.event_type for a in world.Audit.query.filter_by(instance_id=inst.id).all()
                      if a.event_type.startswith('instance_stopped'))
    return in_app(world, q)


def port_locks(world):
    if world.redis is None:
        return []
    return [k for k in list(world.redis.data) if k.startswith('port_lock:') and world.redis.get(k)]
