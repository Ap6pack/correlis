from __future__ import annotations

from typing import Annotated

from correlis_store import AuthenticatedOperatorPrincipal, OperatorRepository, OperatorRole
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from .dependencies import get_database_session
from .operator_auth import get_authenticated_operator

router = APIRouter(prefix="/api/v1", tags=["operators"])


class OperatorTenantGrantResponse(BaseModel):
    tenant_id: str
    role: OperatorRole


class OperatorMeResponse(BaseModel):
    operator_id: str
    display_name: str
    credential_id: str
    tenants: list[OperatorTenantGrantResponse]


@router.get("/operators/me", response_model=OperatorMeResponse)
def get_operator_me(
    principal: Annotated[AuthenticatedOperatorPrincipal, Depends(get_authenticated_operator)],
    session: Annotated[Session, Depends(get_database_session)],
) -> OperatorMeResponse:
    grants = OperatorRepository(session).list_tenant_grants(operator_id=principal.operator_id)
    return OperatorMeResponse(
        operator_id=principal.operator_id,
        display_name=principal.display_name,
        credential_id=principal.credential_id,
        tenants=[OperatorTenantGrantResponse(tenant_id=g.tenant_id, role=g.role) for g in grants],
    )
