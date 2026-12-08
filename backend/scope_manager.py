
import ipaddress
import re

# Local development-only scope registry.
# These entries do not authorize real scanning.
APPROVED_TARGETS = set()


def normalize_target(target: str) -> str:
    return target.strip().lower().rstrip(".")


def is_valid_domain(target: str) -> bool:
    if not target or len(target) > 253:
        return False

    try:
        ipaddress.ip_address(target)
        return False
    except ValueError:
        pass

    labels = target.split(".")

    if len(labels) < 2:
        return False

    pattern = r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"

    return all(
        re.fullmatch(pattern, label) is not None
        for label in labels
    )


def register_target(target: str) -> dict:
    target = normalize_target(target)

    if not is_valid_domain(target):
        return {
            "success": False,
            "message": "Invalid domain name."
        }

    APPROVED_TARGETS.add(target)

    return {
        "success": True,
        "target": target,
        "message": "Target added to the local development scope registry."
    }


def is_in_scope(target: str) -> bool:
    target = normalize_target(target)

    return target in APPROVED_TARGETS


def list_targets() -> list[str]:
    return sorted(APPROVED_TARGETS)

from fastapi import HTTPException


def require_in_scope(target: str) -> str:
    normalized = normalize_target(target)

    if not is_valid_domain(normalized):
        raise HTTPException(
            status_code=400,
            detail="Invalid target domain."
        )

    if not is_in_scope(normalized):
        raise HTTPException(
            status_code=403,
            detail="Target is outside the registered scope."
        )

    return normalized
