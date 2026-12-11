import datetime
from enum import Enum
from typing import Callable, FrozenSet

import boto3
import slack_sdk

import config
import entities
import errors
import event_publisher
import organizations
import s3
import schedule
import sso
from entities import BaseModel
from statement import (
    GroupStatement,
    Statement,
    filter_eligible_statements,
    get_affected_group_statements,
    get_affected_statements,
    restricts_group_membership,
)

logger = config.get_logger("access_control")
cfg = config.get_config()

session = boto3._get_default_session()
org_client = session.client("organizations")
sso_client = session.client("sso-admin")
identitystore_client = session.client("identitystore")
schedule_client = session.client("scheduler")
slack_client = slack_sdk.WebClient(token=cfg.slack_bot_token)


class DecisionReason(Enum):
    RequiresApproval = "RequiresApproval"
    ApprovalNotRequired = "ApprovalNotRequired"
    SelfApproval = "SelfApproval"
    NoStatements = "NoStatements"
    NoApprovers = "NoApprovers"


class AccessRequestDecision(BaseModel):
    grant: bool
    reason: DecisionReason
    based_on_statements: FrozenSet[Statement] | FrozenSet[GroupStatement]
    approvers: FrozenSet[str] = frozenset()
    approver_groups: FrozenSet[str] = frozenset()


def determine_affected_statements(
    statements: FrozenSet[Statement] | FrozenSet[GroupStatement],
    account_id: str | None = None,
    permission_set_name: str | None = None,
    group_id: str | None = None,
    permission_set_arn: str | None = None,
) -> FrozenSet[Statement] | FrozenSet[GroupStatement]:
    if isinstance(statements, FrozenSet) and all(isinstance(item, Statement) for item in statements):
        return get_affected_statements(statements, account_id, permission_set_name, permission_set_arn)  # type: ignore # noqa: PGH003

    if isinstance(statements, FrozenSet) and all(isinstance(item, GroupStatement) for item in statements):
        return get_affected_group_statements(statements, group_id)  # type: ignore # noqa: PGH003

    # About type ignore:
    # For some reason, pylance is not able to understand that we already checked the type of the items in the set,
    # and shows a type error for "statements"
    raise TypeError("Statements contain mixed or unsupported types.")


def make_decision_on_access_request(  # noqa: PLR0911, PLR0913
    statements: FrozenSet[Statement] | FrozenSet[GroupStatement],
    requester_email: str,
    permission_set_name: str | None = None,
    account_id: str | None = None,
    group_id: str | None = None,
    user_group_ids: set[str] | None = None,
    permission_set_arn: str | None = None,
    requester_slack_id: str | None = None,
    approver_group_resolver: Callable[[frozenset[str]], set[str]] | None = None,
) -> AccessRequestDecision:
    """Make a decision on an access request.

    Args:
        statements: The statements to evaluate.
        requester_email: The email of the user requesting access.
        permission_set_name: The name of the permission set being requested.
        account_id: The AWS account ID being requested.
        group_id: The group ID for group-based access requests.
        user_group_ids: The set of SSO group IDs the user belongs to.
            If None, group-based filtering is skipped (backwards compatible).
            If an empty set, only statements without required_group_membership will match.
        permission_set_arn: The ARN of the permission set (optional, for matching ARN-based config).
        requester_slack_id: The Slack ID of the requester (for self-approval via group membership).
        approver_group_resolver: Function that resolves approver group IDs to Slack user IDs.
            Used for checking self-approval eligibility via group membership.
    """
    statements = filter_eligible_statements(statements, user_group_ids)

    affected_statements = determine_affected_statements(statements, account_id, permission_set_name, group_id, permission_set_arn)

    decision_based_on_statements: set[Statement] | set[GroupStatement] = set()
    potential_approvers = set()
    potential_approver_groups: set[str] = set()

    # Helper to check if requester is an approver for a statement (individual or via group)
    def is_requester_approver_for_statement(stmt: Statement | GroupStatement) -> bool:
        if requester_email in stmt.approvers:
            return True
        # Check group membership if resolver is available
        if requester_slack_id and approver_group_resolver and stmt.approver_groups:
            group_user_ids = approver_group_resolver(stmt.approver_groups)
            if requester_slack_id in group_user_ids:
                return True
        return False

    explicit_deny_self_approval = any(
        statement.allow_self_approval is False and is_requester_approver_for_statement(statement) for statement in affected_statements
    )
    explicit_deny_approval_not_required = any(statement.approval_is_not_required is False for statement in affected_statements)

    for statement in affected_statements:
        if statement.approval_is_not_required and not explicit_deny_approval_not_required:
            return AccessRequestDecision(
                grant=True,
                reason=DecisionReason.ApprovalNotRequired,
                based_on_statements=frozenset([statement]),  # type: ignore # noqa: PGH003
            )
        # Check self-approval: requester must be an approver (individual or via group)
        if is_requester_approver_for_statement(statement) and statement.allow_self_approval and not explicit_deny_self_approval:
            return AccessRequestDecision(
                grant=True,
                reason=DecisionReason.SelfApproval,
                based_on_statements=frozenset([statement]),  # type: ignore # noqa: PGH003
            )

        decision_based_on_statements.add(statement)  # type: ignore # noqa: PGH003
        potential_approvers.update(approver for approver in statement.approvers if approver != requester_email)
        potential_approver_groups.update(statement.approver_groups)

    if not decision_based_on_statements:
        return AccessRequestDecision(
            grant=False,
            reason=DecisionReason.NoStatements,
            based_on_statements=frozenset(decision_based_on_statements),
        )

    if not potential_approvers and not potential_approver_groups:
        return AccessRequestDecision(
            grant=False,
            reason=DecisionReason.NoApprovers,
            based_on_statements=frozenset(decision_based_on_statements),
        )

    return AccessRequestDecision(
        grant=False,
        reason=DecisionReason.RequiresApproval,
        approvers=frozenset(potential_approvers),
        approver_groups=frozenset(potential_approver_groups),
        based_on_statements=frozenset(decision_based_on_statements),
    )


class ApproveRequestDecision(BaseModel):
    """Decision on approver request

    grant: bool - Create account assignment, if grant is True
    permit: bool - Allow approver to make an action Approve if permit is True
    based_on_statements: FrozenSet[Statement]
    """

    grant: bool
    permit: bool
    based_on_statements: FrozenSet[Statement] | FrozenSet[GroupStatement]
    requester_ineligible: bool = False


class ExecuteDecisionResult(BaseModel):
    """Result of executing an access decision."""

    granted: bool
    # True when AWS SSO returned ConflictException because another invocation is
    # processing the same (account, permission_set, principal). Caller should skip
    # follow-up side effects — the other invocation will handle them.
    concurrent_operation: bool = False
    schedule_name: str | None = None
    instance_arn: str | None = None
    permission_set_arn: str | None = None
    permission_set_name: str | None = None
    account_id: str | None = None
    user_principal_id: str | None = None
    # For group access
    group_id: str | None = None
    group_name: str | None = None
    identity_store_id: str | None = None
    membership_id: str | None = None
    can_extend_expired_grant: bool = False


def _filter_statements_for_requester(
    statements: FrozenSet[Statement] | FrozenSet[GroupStatement],
    requester_group_resolver: Callable[[], set[str]] | None,
) -> FrozenSet[Statement] | FrozenSet[GroupStatement]:
    """Filter statements to those the requester is currently eligible for.

    Calls ``requester_group_resolver`` at most once, and only when at least one statement
    restricts group membership, so no Identity Center call is made when the answer could not
    change the outcome. If ``requester_group_resolver`` is None, returns ``statements`` unchanged.
    """
    if requester_group_resolver is None or not restricts_group_membership(statements):
        return statements
    return filter_eligible_statements(statements, requester_group_resolver())


def can_extend_account_grant(
    statements: FrozenSet[Statement],
    account_id: str,
    permission_set_name: str,
    requester_group_resolver: Callable[[], set[str]],
    permission_set_arn: str | None = None,
) -> bool:
    """Whether the requester is currently eligible to extend an account grant.

    Only covering statements that allow extension are considered. If an unrestricted covering
    statement allows extension, no Identity Center lookup is made; otherwise the requester's
    current groups are resolved once and checked with the same eligibility filter approval uses.
    """
    affected = get_affected_statements(statements, account_id, permission_set_name, permission_set_arn)
    extendable = frozenset(s for s in affected if s.can_extend_expired_grant)
    if any(not s.required_group_membership for s in extendable):
        return True
    return bool(_filter_statements_for_requester(extendable, requester_group_resolver))


def make_decision_on_approve_request(  # noqa: PLR0913
    action: entities.ApproverAction,
    statements: frozenset[Statement],
    approver_email: str,
    requester_email: str,
    permission_set_name: str | None = None,
    account_id: str | None = None,
    group_id: str | None = None,
    permission_set_arn: str | None = None,
    approver_slack_id: str | None = None,
    approver_group_resolver: Callable[[frozenset[str]], set[str]] | None = None,
    requester_group_resolver: Callable[[], set[str]] | None = None,
) -> ApproveRequestDecision:
    """Make a decision on an approval request.

    Args:
        action: The action being taken (Approve or Deny)
        statements: The statements to evaluate
        approver_email: Email of the approver
        requester_email: Email of the requester
        permission_set_name: Name of the permission set
        account_id: AWS account ID
        group_id: SSO group ID for group-based access
        permission_set_arn: ARN of the permission set
        approver_slack_id: Slack ID of the approver (for checking group membership)
        approver_group_resolver: Function that resolves approver group IDs to Slack user IDs.
            Takes a frozenset of group IDs and returns a set of Slack user IDs.
            Resolution is done per-statement to prevent cross-statement authorization bypass.
        requester_group_resolver: Returns the SSO group IDs the requester belongs to right now.
            Called at most once, and only when approving a statement that restricts membership,
            so no Identity Center call is made when the answer could not change the outcome.
            If None, eligibility is not re-checked and the old behaviour is kept.
    """
    all_affected = determine_affected_statements(statements, account_id, permission_set_name, group_id, permission_set_arn)

    # Re-check the requester's eligibility at approval time, not only at submission time. A pending
    # request outlives the group membership that allowed it, so the submission gate cannot see a
    # requester who left the group in the meantime. Only Approve is filtered: Deny must stay
    # available, otherwise a request whose requester lost eligibility could never be cleared.
    affected_statements = all_affected
    requester_ineligible = False
    if action == entities.ApproverAction.Approve:
        affected_statements = _filter_statements_for_requester(all_affected, requester_group_resolver)
        requester_ineligible = bool(all_affected) and not affected_statements

    for statement in affected_statements:
        is_individual_approver = approver_email in statement.approvers

        # Check if approver is in THIS statement's approver groups (not globally)
        is_group_approver = False
        if approver_slack_id is not None and approver_group_resolver is not None and statement.approver_groups:
            # Resolve only THIS statement's groups
            statement_group_user_ids = approver_group_resolver(statement.approver_groups)
            is_group_approver = approver_slack_id in statement_group_user_ids

        if is_individual_approver or is_group_approver:
            is_self_approval = approver_email == requester_email
            if is_self_approval and statement.allow_self_approval or not is_self_approval:
                return ApproveRequestDecision(
                    grant=action == entities.ApproverAction.Approve,
                    permit=True,
                    based_on_statements=frozenset([statement]),  # type: ignore # noqa: PGH003
                )

    return ApproveRequestDecision(
        grant=False,
        permit=False,
        based_on_statements=affected_statements,  # type: ignore # noqa: PGH003
        requester_ineligible=requester_ineligible,
    )


def execute_decision(  # noqa: PLR0913
    decision: AccessRequestDecision | ApproveRequestDecision,
    permission_set_name: str,
    account_id: str,
    permission_duration: datetime.timedelta,
    approver: entities.slack.User,
    requester: entities.slack.User,
    reason: str,
    thread_ts: str | None = None,
) -> ExecuteDecisionResult:
    logger.info("Executing decision")
    if not decision.grant:
        logger.info("Access request denied")
        return ExecuteDecisionResult(granted=False)

    identity_store_id = sso.get_identity_store_id(cfg, sso_client)
    permission_set = sso.get_permission_set(sso_client, cfg.sso_instance_arn, permission_set_name)
    sso_user_principal_id, secondary_domain_was_used = sso.get_user_principal_id_by_email(
        identity_store_client=identitystore_client, identity_store_id=identity_store_id, email=requester.email, cfg=cfg
    )

    account_assignment = sso.UserAccountAssignment(
        instance_arn=cfg.sso_instance_arn,
        account_id=account_id,
        permission_set_arn=permission_set.arn,
        user_principal_id=sso_user_principal_id,
    )

    logger.info("Creating account assignment", extra={"account_assignment": account_assignment})

    try:
        account_assignment_status = sso.create_account_assignment_and_wait_for_result(
            sso_client,
            account_assignment,
        )
    except Exception as e:
        if errors.is_conflict_exception(e):
            # Another invocation (typically a second approver clicking concurrently, or a
            # Slack webhook retry) is already creating this assignment. Skip the audit /
            # schedule / Slack side effects — the winning invocation will produce them.
            logger.warning(
                "Concurrent CreateAccountAssignment already in progress, skipping follow-up",
                extra={"account_assignment": account_assignment},
            )
            return ExecuteDecisionResult(granted=False, concurrent_operation=True)
        raise

    # Fetch account name now to avoid API call during revocation
    account = organizations.describe_account(org_client, account_id)

    s3.log_operation(
        audit_entry=s3.AuditEntry(
            account_id=account_id,
            role_name=permission_set.name,
            reason=reason,
            requester_slack_id=requester.id,
            requester_email=requester.email,
            approver_slack_id=approver.id,
            approver_email=approver.email,
            request_id=account_assignment_status.request_id,
            operation_type="grant",
            permission_duration=permission_duration,
            sso_user_principal_id=sso_user_principal_id,
            audit_entry_type="account",
            secondary_domain_was_used=secondary_domain_was_used,
        ),
    )

    revoke_at = (datetime.datetime.now(datetime.timezone.utc) + permission_duration).replace(microsecond=0)

    event_publisher.publish_access_event(
        action="grant",
        account_id=account_id,
        permission_set_name=permission_set.name,
        permission_set_arn=permission_set.arn,
        user_principal_id=sso_user_principal_id,
        user_email=requester.email,
        expires_at=int(revoke_at.timestamp()),
    )

    # Check if any matching statement enables extend expired grant
    can_extend = any(getattr(s, "can_extend_expired_grant", False) for s in decision.based_on_statements)

    try:
        _, schedule_name = schedule.schedule_revoke_event(
            permission_duration=permission_duration,
            schedule_client=schedule_client,
            approver=approver,
            requester=requester,
            user_account_assignment=account_assignment,
            slack_client=slack_client,
            thread_ts=thread_ts,
            permission_set_name=permission_set.name,
            account_name=account.name,
            can_extend_expired_grant=can_extend,
            extensions_count=0,
            revoke_at=revoke_at,
        )
    except Exception as e:
        _rollback_account_grant_on_schedule_failure(
            error=e,
            account_assignment=account_assignment,
            permission_set_name=permission_set.name,
            account_id=account_id,
            requester=requester,
            approver=approver,
        )
        raise

    return ExecuteDecisionResult(
        granted=True,
        schedule_name=schedule_name,
        instance_arn=cfg.sso_instance_arn,
        permission_set_arn=permission_set.arn,
        permission_set_name=permission_set.name,
        account_id=account_id,
        user_principal_id=sso_user_principal_id,
        can_extend_expired_grant=can_extend,
    )


def _rollback_account_grant_on_schedule_failure(  # noqa: PLR0913
    error: Exception,
    account_assignment: sso.UserAccountAssignment,
    permission_set_name: str,
    account_id: str,
    requester: entities.slack.User,
    approver: entities.slack.User,
) -> None:
    """Best-effort cleanup when revoke-scheduling fails after the SSO grant already succeeded.
    Revokes the assignment and alerts the channel so an admin is aware regardless."""
    logger.error(
        "schedule_revoke_event failed after SSO grant succeeded; attempting rollback",
        extra={"error": str(error), "account_assignment": account_assignment},
    )
    rollback_ok = False
    try:
        sso.delete_account_assignment_and_wait_for_result(sso_client, account_assignment)
        rollback_ok = True
        logger.info("Rolled back account assignment after schedule failure", extra={"account_assignment": account_assignment})
    except Exception as rollback_error:
        logger.exception("Rollback of account assignment failed", extra={"rollback_error": str(rollback_error)})

    if rollback_ok:
        status = "rolled back"
    else:
        status = (
            f"NOT rolled back — MANUAL CLEANUP REQUIRED in AWS IAM Identity Center. "
            f"Go to AWS Console → IAM Identity Center → AWS accounts → account `{account_id}` → "
            f"find principal `{account_assignment.user_principal_id}` with permission set "
            f"`{permission_set_name}` → remove assignment"
        )
    ping = f"<!subteam^{cfg.cleanup_alert_slack_group}> " if cfg.cleanup_alert_slack_group else ""
    alert = (
        f"{ping}:rotating_light: SSO Elevator: failed to schedule auto-revoke for <@{requester.id}> "
        f"on account `{account_id}` / permission set `{permission_set_name}` "
        f"(approver <@{approver.id}>). Grant was {status}. Error: `{error}`."
    )
    try:
        slack_client.chat_postMessage(channel=cfg.error_channel_id, text=alert)
    except Exception as slack_error:
        logger.exception("Failed to post schedule-failure alert to Slack", extra={"slack_error": str(slack_error)})


def execute_decision_on_group_request(  # noqa: PLR0913
    decision: AccessRequestDecision | ApproveRequestDecision,
    group: entities.aws.SSOGroup,
    permission_duration: datetime.timedelta,
    approver: entities.slack.User,
    requester: entities.slack.User,
    reason: str,
    identity_store_id: str,
    thread_ts: str | None = None,
) -> ExecuteDecisionResult:
    logger.info("Executing decision")
    if not decision.grant:
        logger.info("Access request denied")
        return ExecuteDecisionResult(granted=False)

    sso_user_principal_id, secondary_domain_was_used = sso.get_user_principal_id_by_email(
        identity_store_client=identitystore_client,
        identity_store_id=identity_store_id,
        email=requester.email,
        cfg=cfg,
    )

    if membership_id := sso.is_user_in_group(
        identity_store_id=identity_store_id,
        group_id=group.id,
        sso_user_id=sso_user_principal_id,
        identity_store_client=identitystore_client,
    ):
        logger.info(
            "User is already in the group", extra={"group_id": group.id, "user_id": sso_user_principal_id, "membership_id": membership_id}
        )
    else:
        try:
            membership_id = sso.add_user_to_a_group(group.id, sso_user_principal_id, identity_store_id, identitystore_client)[
                "MembershipId"
            ]
        except Exception as e:
            if errors.is_conflict_exception(e):
                logger.warning(
                    "Concurrent group-membership creation already in progress, skipping follow-up",
                    extra={"group_id": group.id, "user_id": sso_user_principal_id},
                )
                return ExecuteDecisionResult(granted=False, concurrent_operation=True)
            raise
        logger.info(
            "User added to the group", extra={"group_id": group.id, "user_id": sso_user_principal_id, "membership_id": membership_id}
        )

    s3.log_operation(
        audit_entry=s3.AuditEntry(
            group_name=group.name,
            group_id=group.id,
            reason=reason,
            requester_slack_id=requester.id,
            requester_email=requester.email,
            approver_slack_id=approver.id,
            approver_email=approver.email,
            operation_type="grant",
            permission_duration=permission_duration,
            audit_entry_type="group",
            sso_user_principal_id=sso_user_principal_id,
            secondary_domain_was_used=secondary_domain_was_used,
        ),
    )

    # Check if any matching statement enables extend expired grant
    can_extend = any(getattr(s, "can_extend_expired_grant", False) for s in decision.based_on_statements)

    group_assignment = sso.GroupAssignment(
        identity_store_id=identity_store_id,
        group_name=group.name,
        group_id=group.id,
        user_principal_id=sso_user_principal_id,
        membership_id=membership_id,
    )
    try:
        _, schedule_name = schedule.schedule_group_revoke_event(
            permission_duration=permission_duration,
            schedule_client=schedule_client,
            approver=approver,
            requester=requester,
            group_assignment=group_assignment,
            slack_client=slack_client,
            thread_ts=thread_ts,
            can_extend_expired_grant=can_extend,
            extensions_count=0,
        )
    except Exception as e:
        _rollback_group_grant_on_schedule_failure(
            error=e,
            group_assignment=group_assignment,
            requester=requester,
            approver=approver,
        )
        raise

    return ExecuteDecisionResult(
        granted=True,
        schedule_name=schedule_name,
        group_id=group.id,
        group_name=group.name,
        identity_store_id=identity_store_id,
        membership_id=membership_id,
        user_principal_id=sso_user_principal_id,
        can_extend_expired_grant=can_extend,
    )


def _rollback_group_grant_on_schedule_failure(
    error: Exception,
    group_assignment: sso.GroupAssignment,
    requester: entities.slack.User,
    approver: entities.slack.User,
) -> None:
    """Best-effort cleanup when group revoke-scheduling fails after the membership was added."""
    logger.error(
        "schedule_group_revoke_event failed after membership add succeeded; attempting rollback",
        extra={"error": str(error), "group_assignment": group_assignment},
    )
    rollback_ok = False
    try:
        sso.remove_user_from_group(
            group_assignment.identity_store_id,
            group_assignment.membership_id,
            identitystore_client,
        )
        rollback_ok = True
        logger.info("Rolled back group membership after schedule failure", extra={"group_assignment": group_assignment})
    except Exception as rollback_error:
        logger.exception("Rollback of group membership failed", extra={"rollback_error": str(rollback_error)})

    if rollback_ok:
        status = "rolled back"
    else:
        status = (
            f"NOT rolled back — MANUAL CLEANUP REQUIRED in AWS IAM Identity Center. "
            f"Go to AWS Console → IAM Identity Center → Groups → `{group_assignment.group_name}` → "
            f"remove principal `{group_assignment.user_principal_id}` from the group"
        )
    ping = f"<!subteam^{cfg.cleanup_alert_slack_group}> " if cfg.cleanup_alert_slack_group else ""
    alert = (
        f"{ping}:rotating_light: SSO Elevator: failed to schedule auto-revoke for <@{requester.id}> "
        f"in group `{group_assignment.group_name}` (approver <@{approver.id}>). "
        f"Membership was {status}. Error: `{error}`."
    )
    try:
        slack_client.chat_postMessage(channel=cfg.error_channel_id, text=alert)
    except Exception as slack_error:
        logger.exception("Failed to post schedule-failure alert to Slack", extra={"slack_error": str(slack_error)})
