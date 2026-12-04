"""
Anti-Cheat Service - Flag validation and cheat detection
"""
import logging
from collections import namedtuple
from datetime import datetime
from flask import request
from CTFd.models import db
from ..models.flag import ContainerFlag, ContainerFlagAttempt
from ..models.audit import ContainerAuditLog
from .flag_service import FlagService
from ..utils.flag_check import (
    check_random, check_static, CORRECT, INCORRECT, EXPIRED, OTHER_AFTER_SOLVE, REUSE,
)
from ..utils.cheat_policy import ACTION_LABELS, ban_targets, flag_fingerprint, parse_policy

logger = logging.getLogger(__name__)

#: Outcome of one submission. kind is a utils.flag_check verdict kind;
#: instance_id is the instance whose random flag was submitted (None for
#: static flags and unknown flags).
FlagResult = namedtuple('FlagResult', 'is_correct message is_cheating kind instance_id')


class AntiCheatService:
    """
    Service to validate flags and detect cheating
    """
    
    def __init__(self, flag_service: FlagService, notification_service=None):
        self.flag_service = flag_service
        self.notification_service = notification_service
    
    def validate_flag(
        self,
        challenge_id: int,
        account_id: int,
        user_id: int,
        submitted_flag: str
    ) -> tuple:
        """
        Validate submitted flag
        
        Args:
            challenge_id: Challenge ID
            account_id: Team/User ID
            user_id: Actual user submitting
            submitted_flag: Submitted flag text
        
        Returns:
            (is_correct: bool, message: str, is_cheating: bool)
        """
        return tuple(self.check_flag(challenge_id, account_id, user_id, submitted_flag))[:3]

    @staticmethod
    def _account_solved(challenge_id, account_id) -> bool:
        from CTFd.models import Solves
        return Solves.query.filter_by(challenge_id=challenge_id, account_id=account_id).first() is not None

    def check_flag(self, challenge_id: int, account_id: int, user_id: int, submitted_flag: str) -> FlagResult:
        """validate_flag() with the verdict kind and the flag's instance (see FlagResult)."""
        result = self._check_flag(challenge_id, account_id, user_id, submitted_flag)
        if isinstance(result, FlagResult):
            return result
        is_correct, message, is_cheating = result
        return FlagResult(is_correct, message, is_cheating, CORRECT if is_correct else INCORRECT, None)

    def _check_flag(self, challenge_id, account_id, user_id, submitted_flag):
        # Get challenge to check flag mode
        from ..models.challenge import ContainerChallenge
        challenge = ContainerChallenge.query.get(challenge_id)
        if not challenge:
            return (False, "Challenge not found", False)
        
        # Hash submitted flag
        flag_hash = FlagService.hash_flag(submitted_flag)
        ip_address = request.remote_addr if request else None
        user_agent = request.headers.get('User-Agent') if request else None
        
        # Create attempt log (always)
        attempt = ContainerFlagAttempt(
            challenge_id=challenge_id,
            account_id=account_id,
            user_id=user_id,
            submitted_flag_hash=flag_hash,
            ip_address=ip_address,
            user_agent=user_agent
        )
        
        # STATIC FLAG: Compare directly with challenge flag
        if challenge.flag_mode == 'static':
            static_flag = f"{challenge.flag_prefix}{challenge.flag_suffix}"
            
            if check_static(submitted_flag, static_flag).is_correct:
                # Correct static flag
                attempt.is_correct = True
                attempt.is_cheating = False
                
                # Audit log
                audit_log = ContainerAuditLog(
                    event_type='flag_submitted_correct',
                    challenge_id=challenge_id,
                    account_id=account_id,
                    user_id=user_id,
                    details={'flag_mode': 'static', 'ip_address': ip_address},
                    severity='info',
                    ip_address=ip_address,
                    user_agent=user_agent
                )
                
                db.session.add(attempt)
                db.session.add(audit_log)
                db.session.commit()
                
                logger.info(f"Account {account_id} correctly submitted static flag for challenge {challenge_id}")
                return (True, "Correct", False)
            else:
                # Wrong static flag
                attempt.is_correct = False
                attempt.is_cheating = False
                db.session.add(attempt)
                db.session.commit()
                
                logger.info(f"Account {account_id} submitted incorrect static flag for challenge {challenge_id}")
                return (False, "Incorrect", False)
        
        # RANDOM FLAG: look the hash up among the flags issued for THIS
        # challenge only. A flag issued for another challenge must never solve
        # this one (and is not treated as reuse either).
        def lookup(h, cid):
            return ContainerFlag.query.filter_by(flag_hash=h, challenge_id=cid).first()

        verdict, flag_record = check_random(flag_hash, challenge_id, account_id, lookup,
                                            submitter_solved=self._account_solved(challenge_id, account_id))

        if verdict.kind in (INCORRECT, EXPIRED):
            attempt.is_correct = False
            attempt.is_cheating = False
            db.session.add(attempt)
            db.session.commit()

            logger.info(f"Account {account_id} submitted a {verdict.kind} flag for challenge {challenge_id}")
            return FlagResult(False, verdict.message, False, verdict.kind,
                              flag_record.instance_id if flag_record else None)

        # Another account's flag from an account that already solved the
        # challenge (e.g. while replaying it): nothing can be gained, so it
        # is recorded and audited, but it is not a cheat detection
        if verdict.kind == OTHER_AFTER_SOLVE:
            attempt.is_correct = False
            attempt.is_cheating = False
            attempt.flag_owner_account_id = flag_record.account_id
            audit_log = ContainerAuditLog(
                event_type='flag_of_other_account_after_solve',
                challenge_id=challenge_id,
                account_id=account_id,
                user_id=user_id,
                details={
                    'submitted_flag_hash': flag_hash,
                    'actual_owner_account_id': flag_record.account_id,
                    'flag_status': flag_record.flag_status,
                    'ip_address': ip_address,
                },
                severity='warning',
                ip_address=ip_address,
                user_agent=user_agent
            )
            db.session.add(attempt)
            db.session.add(audit_log)
            db.session.commit()
            logger.info(f"Account {account_id} (already solved) submitted a flag of account "
                        f"{flag_record.account_id} for challenge {challenge_id}")
            return FlagResult(False, verdict.message, False, verdict.kind, None)

        # Flag belongs to a different account → CHEATING
        if verdict.kind == REUSE:
            attempt.is_correct = False
            attempt.is_cheating = True
            attempt.flag_owner_account_id = flag_record.account_id
            
            from CTFd.models import Teams, Users
            from CTFd.utils import get_config
            from ..models.config import ContainerConfig

            is_team_mode = get_config('user_mode') == 'teams'
            Account = Teams if is_team_mode else Users
            submitter = Account.query.get(account_id)
            owner = Account.query.get(flag_record.account_id)

            # Auto-ban is opt-in (setting "cheat_autoban"); by default the
            # reuse is logged, audited and alerted, and admins decide.
            policy = parse_policy(ContainerConfig.get('cheat_autoban', 'off'))
            banned = []
            for target_id in ban_targets(policy, account_id, flag_record.account_id):
                target = submitter if target_id == account_id else owner
                if not target:
                    continue
                target.banned = True
                if is_team_mode:
                    # A banned team's members must not keep playing
                    for member in Users.query.filter_by(team_id=target_id).all():
                        member.banned = True
                banned.append(target_id)
                logger.critical(f"BANNED {'team' if is_team_mode else 'user'} {target_id} ({target.name}) for flag reuse on challenge {challenge_id}")
            
            # Audit log with critical severity
            audit_log = ContainerAuditLog(
                event_type='flag_reuse_detected',
                challenge_id=challenge_id,
                account_id=account_id,
                user_id=user_id,
                details={
                    'submitted_flag_hash': flag_hash,
                    'actual_owner_account_id': flag_record.account_id,
                    'flag_status': flag_record.flag_status,
                    'ip_address': ip_address,
                    'autoban_policy': policy,
                    'banned_account_ids': banned,
                },
                severity='critical',
                ip_address=ip_address,
                user_agent=user_agent
            )
            
            db.session.add(attempt)
            db.session.add(audit_log)
            db.session.commit()
            
            logger.warning(
                f"CHEAT DETECTED: Account {account_id} submitted flag belonging to {flag_record.account_id} "
                f"for challenge {challenge_id} - {ACTION_LABELS[policy]}"
            )
            
            # Discord alert: names and a hash prefix only, never the flag itself
            if self.notification_service:
                self.notification_service.notify_cheat(
                    submitter=submitter.name if submitter else f'#{account_id}',
                    owner=owner.name if owner else f'#{flag_record.account_id}',
                    challenge=challenge.name,
                    flag_ref=flag_fingerprint(flag_hash),
                    action=ACTION_LABELS[policy],
                )
            
            # Don't reveal to user that flag reuse was detected
            return FlagResult(False, "Incorrect", True, REUSE, None)
        
        # 7. Flag is correct and belongs to this account
        if flag_record.account_id == account_id:
            # 7.1. Already submitted (duplicate)
            if flag_record.flag_status == 'submitted_correct':
                attempt.is_correct = True
                attempt.is_cheating = False
                db.session.add(attempt)
                db.session.commit()
                
                logger.info(f"Account {account_id} re-submitted already solved challenge {challenge_id}")
                return FlagResult(True, "Already solved", False, verdict.kind, flag_record.instance_id)
            
            # 7.2. First correct submission
            flag_record.mark_as_submitted(user_id, ip_address)
            
            # Note: Do NOT update instance status here
            # The ContainerService.stop_instance() will handle it when called after validation
            # This allows __init__.py to find instance with status='running' to stop it
            
            attempt.is_correct = True
            attempt.is_cheating = False
            
            # Audit log
            audit_log = ContainerAuditLog(
                event_type='flag_submitted_correct',
                instance_id=flag_record.instance_id,
                challenge_id=challenge_id,
                account_id=account_id,
                user_id=user_id,
                details={'ip_address': ip_address},
                severity='info',
                ip_address=ip_address,
                user_agent=user_agent
            )
            
            db.session.add(attempt)
            db.session.add(audit_log)
            db.session.commit()
            
            logger.info(f"Account {account_id} correctly solved challenge {challenge_id}")
            
            return FlagResult(True, "Correct!", False, CORRECT, flag_record.instance_id)
        
        # 8. Fallback
        return (False, "Unexpected error", False)
    
    def get_cheat_attempts(self, limit=100):
        """
        Get recent cheat attempts
        
        Returns:
            List of ContainerFlagAttempt records where is_cheating=True
        """
        return ContainerFlagAttempt.query.filter_by(
            is_cheating=True
        ).order_by(
            ContainerFlagAttempt.timestamp.desc()
        ).limit(limit).all()
    
    def get_account_attempts(self, account_id, challenge_id=None):
        """
        Get flag attempts for an account
        
        Args:
            account_id: Account ID
            challenge_id: Optional challenge filter
        
        Returns:
            List of attempts
        """
        query = ContainerFlagAttempt.query.filter_by(account_id=account_id)
        
        if challenge_id:
            query = query.filter_by(challenge_id=challenge_id)
        
        return query.order_by(ContainerFlagAttempt.timestamp.desc()).all()
