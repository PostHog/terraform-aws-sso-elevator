"""Publishes access change events to EventBridge.

When EVENT_BUS_ARN is configured, publishes events after SSO account
assignment grants and revocations. Downstream consumers (e.g. Lambda
functions that update EKS aws-auth ConfigMaps) can subscribe to these
events via EventBridge rules.
"""

import json
import os

import boto3
from mypy_boto3_events import EventBridgeClient

import config

logger = config.get_logger(service="event_publisher")

_events_client: EventBridgeClient | None = None


def _get_events_client() -> EventBridgeClient:
    global _events_client  # noqa: PLW0603
    if _events_client is None:
        _events_client = boto3.client("events")
    return _events_client


def _get_event_bus_arn() -> str:
    return os.environ.get("EVENT_BUS_ARN", "")


def is_enabled() -> bool:
    return bool(_get_event_bus_arn())


def publish_access_event(  # noqa: PLR0913
    action: str,
    account_id: str,
    permission_set_name: str,
    permission_set_arn: str,
    user_principal_id: str,
    user_email: str | None,
    expires_at: int | None,
) -> None:
    """Publish an access change event to EventBridge.

    No-ops if EVENT_BUS_ARN is not set or empty.
    Logs errors but does not raise — event publishing should never
    block the main grant/revoke flow.
    """
    if not is_enabled():
        return
    bus_arn = _get_event_bus_arn()

    detail = {
        "action": action,
        "account_id": account_id,
        "permission_set_name": permission_set_name,
        "permission_set_arn": permission_set_arn,
        "user_principal_id": user_principal_id,
        "user_email": user_email,
        "expires_at": expires_at,
    }

    try:
        response = _get_events_client().put_events(
            Entries=[
                {
                    "Source": "sso-elevator",
                    "DetailType": "AccessChange",
                    "EventBusName": bus_arn,
                    "Detail": json.dumps(detail),
                }
            ]
        )
        if response.get("FailedEntryCount", 0) > 0:
            logger.error(
                "Failed to publish EventBridge event",
                extra={"response": response, "detail": detail},
            )
        else:
            logger.info(
                "Published %s event for %s on account %s",
                action,
                permission_set_name,
                account_id,
            )
    except Exception:
        logger.exception(
            "Error publishing EventBridge event",
            extra={"detail": detail},
        )
