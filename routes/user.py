"""
User-facing Routes - Container operations for players
"""
from flask import Blueprint, request, jsonify
from CTFd.utils.decorators import (
    authed_only,
    during_ctf_time_only,
    ratelimit,
    require_verified_emails
)
from CTFd.utils.user import get_current_user
from CTFd.utils import get_config
from CTFd.models import db
from ..models.instance import ContainerInstance
from ..models.challenge import ContainerChallenge
from ..utils.access import is_playable
from ..utils.errors import ChallengeLocked, ChallengeUnavailable, ContainerError

import logging
logger = logging.getLogger(__name__)

user_bp = Blueprint('containers_user', __name__, url_prefix='/api/v1/containers')

ACTIVE_INSTANCE_STATES = ('running', 'provisioning', 'stopping', 'error')
RUNNING_LIKE_STATES = ('running', 'provisioning')

# Global services (will be injected by plugin init)
container_service = None
flag_service = None
anticheat_service = None


def set_services(c_service, f_service, a_service):
    """Inject services"""
    global container_service, flag_service, anticheat_service
    container_service = c_service
    flag_service = f_service
    anticheat_service = a_service


def error_response(e, action='process the request'):
    """
    Map an exception to a JSON error. ContainerError messages are meant for
    players; anything else is logged and answered with a generic message so
    Docker/SQL internals do not leak to the browser.
    """
    if isinstance(e, ContainerError):
        return jsonify({'error': str(e)}), e.status_code
    logger.error(f"Container route failed to {action}: {e}", exc_info=True)
    return jsonify({'error': f'Could not {action} - please try again, or contact an admin if it keeps failing.'}), 500


def load_playable_challenge(challenge_id, account_id):
    """
    Load a container challenge the current player may start, renew or
    restart. Hidden/locked challenges answer exactly like missing ones, so
    their IDs cannot be probed; prerequisite-locked ones say so (CTFd shows
    them on the board anyway). Admins may use every challenge.
    """
    from CTFd.models import Challenges, Solves
    from CTFd.utils.config.visibility import challenges_visible
    from CTFd.utils.user import is_admin

    try:
        challenge_id = int(challenge_id)
    except (TypeError, ValueError):
        raise ChallengeUnavailable('Challenge not found')

    challenge = ContainerChallenge.query.get(challenge_id)
    if not challenge:
        raise ChallengeUnavailable('Challenge not found')

    admin = is_admin()
    if not admin and (challenge.state != 'visible' or not challenges_visible()):
        raise ChallengeUnavailable('Challenge not found')

    if challenge.requirements and not admin:
        solved = [cid for (cid,) in Solves.query.with_entities(Solves.challenge_id)
                  .filter_by(account_id=account_id).all()]
        existing = [cid for (cid,) in Challenges.query.with_entities(Challenges.id).all()]
        if not is_playable(challenge.state, challenge.requirements, solved, existing):
            raise ChallengeLocked('This challenge is locked - solve its prerequisites first')

    return challenge


def get_account_id():
    """
    Get account ID based on CTF mode
    Returns: (account_id, is_team_mode)
    """
    user = get_current_user()
    if not user:
        raise Exception("User not authenticated")
    
    mode = get_config('user_mode')
    is_team_mode = (mode == 'teams')
    
    if is_team_mode:
        if not user.team_id:
            raise Exception("You must be on a team to access this feature")
        return user.team_id, True
    else:
        return user.id, False


@user_bp.route('/request', methods=['POST'])
@authed_only
@during_ctf_time_only
@require_verified_emails
@ratelimit(method='POST', limit=10, interval=60)
def request_container():
    """
    Request a new container or get existing one
    
    Body:
        {
            "challenge_id": 123
        }
    
    Response:
        {
            "status": "created" | "existing",
            "instance_uuid": "...",
            "connection": {
                "host": "...",
                "port": 12345,
                "type": "ssh",
                "info": "..."
            },
            "expires_at": "2024-01-01T00:00:00Z"
        }
    """
    try:
        data = request.get_json()
        challenge_id = data.get('challenge_id')
        
        if not challenge_id:
            return jsonify({'error': 'challenge_id is required'}), 400
        
        user = get_current_user()
        account_id, is_team_mode = get_account_id()
        
        # Challenge must exist, be visible and unlocked for this account
        challenge = load_playable_challenge(challenge_id, account_id)
        challenge_id = challenge.id
        
        # Check if already has running instance
        existing = ContainerInstance.query.filter_by(
            challenge_id=challenge_id,
            account_id=account_id
        ).filter(
            ContainerInstance.status.in_(RUNNING_LIKE_STATES)
        ).first()
        
        # Self-heal stale expired records so users can fetch a new instance immediately.
        if existing and existing.is_expired():
            container_service.stop_instance(existing, user.id, reason='expired')
            existing = None

        if existing and not existing.is_expired():
            # Return existing instance
            return jsonify({
                'status': 'existing',
                'instance_uuid': existing.uuid,
                'connection': {
                    'host': existing.connection_host,
                    'port': existing.connection_port,
                    'type': existing.connection_info.get('type') if existing.connection_info else 'ssh',
                    'info': existing.connection_info.get('info') if existing.connection_info else '',
                    'urls': existing.connection_info.get('urls') if existing.connection_info else None
                },
                'expires_at': int(existing.expires_at.timestamp() * 1000),
                'renewal_count': existing.renewal_count,
                'max_renewals': challenge.get_max_renewals()
            })
        
        # Create new instance
        instance = container_service.create_instance(
            challenge_id=challenge_id,
            account_id=account_id,
            user_id=user.id
        )
        
        return jsonify({
            'status': 'created',
            'instance_uuid': instance.uuid,
            'connection': {
                'host': instance.connection_host,
                'port': instance.connection_port,
                'ports': instance.connection_ports,
                'type': instance.connection_info.get('type') if instance.connection_info else 'ssh',
                'info': instance.connection_info.get('info') if instance.connection_info else '',
                'urls': instance.connection_info.get('urls') if instance.connection_info else None
            },
            'expires_at': int(instance.expires_at.timestamp() * 1000),
            'renewal_count': instance.renewal_count,
            'max_renewals': challenge.get_max_renewals()
        })
        
    except Exception as e:
        return error_response(e, 'start the container')


@user_bp.route('/running', methods=['GET'])
@authed_only
def list_running():
    """
    List challenge IDs for which the current account has an active instance.
    Used by the challenge board to color tiles with a running container.
    """
    try:
        account_id, _ = get_account_id()

        instances = ContainerInstance.query.filter_by(
            account_id=account_id
        ).filter(
            ContainerInstance.status.in_(RUNNING_LIKE_STATES),
            ContainerInstance.expires_at > db.func.now()
        ).all()

        return jsonify({'challenge_ids': [i.challenge_id for i in instances]})

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@user_bp.route('/info/<int:challenge_id>', methods=['GET'])
@authed_only
@during_ctf_time_only
@require_verified_emails
def get_container_info(challenge_id):
    """
    Get info about running container for a challenge
    
    Response:
        {
            "status": "running" | "not_found",
            "connection": {...},
            "expires_at": "..."
        }
    """
    try:
        account_id, _ = get_account_id()
        
        instance = ContainerInstance.query.filter_by(
            challenge_id=challenge_id,
            account_id=account_id
        ).filter(
            ContainerInstance.status.in_(RUNNING_LIKE_STATES)
        ).first()
        
        if instance and instance.is_expired():
            # Keep DB/container state consistent once the client sees expiration.
            container_service.stop_instance(instance, user_id=None, reason='expired')
            return jsonify({'status': 'not_found'})

        # Self-heal: the DB says running but the container died/was removed
        # (crash, OOM-kill with auto_remove, manual docker rm). Only act on a
        # definitive False - None means Docker is unreachable, don't guess.
        if (instance and instance.status == 'running' and instance.container_id
                and container_service
                and container_service.docker.container_exists(instance.container_id) is False):
            container_service.stop_instance(instance, user_id=None, reason='died')
            return jsonify({'status': 'not_found'})

        if not instance:
            return jsonify({'status': 'not_found'})
        
        # Update last accessed
        instance.last_accessed_at = db.func.now()
        db.session.commit()
        
        return jsonify({
            'status': instance.status,
            'instance_uuid': instance.uuid,
            'connection': {
                'host': instance.connection_host,
                'port': instance.connection_port,
                'ports': instance.connection_ports,
                'type': instance.connection_info.get('type') if instance.connection_info else 'ssh',
                'info': instance.connection_info.get('info') if instance.connection_info else '',
                'urls': instance.connection_info.get('urls') if instance.connection_info else None
            },
            'expires_at': int(instance.expires_at.timestamp() * 1000),
            'renewal_count': instance.renewal_count
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@user_bp.route('/renew', methods=['POST'])
@authed_only
@during_ctf_time_only
@require_verified_emails
@ratelimit(method='POST', limit=10, interval=60)
def renew_container():
    """
    Renew (extend) container expiration
    
    Body:
        {
            "challenge_id": 123
        }
    
    Response:
        {
            "success": true,
            "expires_at": "...",
            "renewal_count": 2
        }
    """
    try:
        data = request.get_json()
        challenge_id = data.get('challenge_id')
        
        if not challenge_id:
            return jsonify({'error': 'challenge_id is required'}), 400
        
        user = get_current_user()
        account_id, _ = get_account_id()

        # Renewing is refused once a challenge is hidden or locked
        challenge = load_playable_challenge(challenge_id, account_id)
        challenge_id = challenge.id
        
        instance = ContainerInstance.query.filter_by(
            challenge_id=challenge_id,
            account_id=account_id,
            status='running'
        ).first()
        
        if not instance:
            return jsonify({'error': 'No running container found'}), 404
        
        instance = container_service.renew_instance(instance, user.id)
        
        return jsonify({
            'success': True,
            'expires_at': int(instance.expires_at.timestamp() * 1000),
            'renewal_count': instance.renewal_count
        })
        
    except Exception as e:
        return error_response(e, 'renew the container')


@user_bp.route('/stop', methods=['POST'])
@authed_only
@during_ctf_time_only
@require_verified_emails
@ratelimit(method='POST', limit=10, interval=60)
def stop_container():
    """
    Stop running container
    
    Body:
        {
            "challenge_id": 123
        }
    
    Response:
        {
            "success": true
        }
    """
    try:
        data = request.get_json()
        challenge_id = data.get('challenge_id')
        
        if not challenge_id:
            return jsonify({'error': 'challenge_id is required'}), 400
        
        user = get_current_user()
        account_id, _ = get_account_id()
        
        instance = ContainerInstance.query.filter_by(
            challenge_id=challenge_id,
            account_id=account_id
        ).filter(
            ContainerInstance.status.in_(ACTIVE_INSTANCE_STATES)
        ).order_by(ContainerInstance.created_at.desc()).first()
        
        if not instance:
            # Idempotent success: if there is no active instance, terminate is already complete.
            return jsonify({'success': True, 'status': 'already_stopped'})
        
        success = container_service.stop_instance(instance, user.id, reason='manual')

        if success:
            return jsonify({'success': True})
        else:
            return jsonify({'error': 'Failed to stop container'}), 500

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@user_bp.route('/restart', methods=['POST'])
@authed_only
@during_ctf_time_only
@require_verified_emails
@ratelimit(method='POST', limit=6, interval=60)
def restart_container():
    """
    Restart container: stop the current instance and provision a fresh one
    (with a new flag)

    Body:
        {
            "challenge_id": 123
        }

    Response:
        {
            "status": "restarted",
            "instance_uuid": "...",
            "connection": {...},
            "expires_at": 1700000000000,
            "renewal_count": 0,
            "max_renewals": 3
        }
    """
    try:
        data = request.get_json()
        challenge_id = data.get('challenge_id')

        if not challenge_id:
            return jsonify({'error': 'challenge_id is required'}), 400

        user = get_current_user()
        account_id, _ = get_account_id()

        # Challenge must exist, be visible and unlocked for this account
        challenge = load_playable_challenge(challenge_id, account_id)
        challenge_id = challenge.id

        instance = ContainerInstance.query.filter_by(
            challenge_id=challenge_id,
            account_id=account_id
        ).filter(
            ContainerInstance.status.in_(ACTIVE_INSTANCE_STATES)
        ).order_by(ContainerInstance.created_at.desc()).first()

        # Same refusals as a fresh request, before anything is stopped
        container_service.check_can_start(challenge, account_id)

        if instance:
            # Any reason != 'solved' drops the temporary flag; restart
            # generates a fresh flag with the new instance.
            if not container_service.stop_instance(instance, user.id, reason='restart'):
                return jsonify({'error': 'Could not stop the current instance - please try again'}), 500

        # Create a fresh instance. create_instance() applies the same checks
        # as /request, including the per-account concurrent limit: restarting
        # a challenge with no live instance must not bypass it.
        instance = container_service.create_instance(
            challenge_id=challenge_id,
            account_id=account_id,
            user_id=user.id
        )

        return jsonify({
            'status': 'restarted',
            'instance_uuid': instance.uuid,
            'connection': {
                'host': instance.connection_host,
                'port': instance.connection_port,
                'ports': instance.connection_ports,
                'type': instance.connection_info.get('type') if instance.connection_info else 'ssh',
                'info': instance.connection_info.get('info') if instance.connection_info else '',
                'urls': instance.connection_info.get('urls') if instance.connection_info else None
            },
            'expires_at': int(instance.expires_at.timestamp() * 1000),
            'renewal_count': instance.renewal_count,
            'max_renewals': challenge.get_max_renewals()
        })

    except Exception as e:
        return error_response(e, 'restart the container')
