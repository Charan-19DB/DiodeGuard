from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.config import get_settings
from app.security import require_admin
from models.db_models import User

settings = get_settings()
router = APIRouter(prefix="/simulate", tags=["Simulator"])


@router.post("/attack")
async def trigger_simulated_attack(
    type: str = Query(..., description="Threat type to simulate"),
    _: User = Depends(require_admin),
) -> dict:
    if not settings.enable_simulator:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Simulator is disabled in real-time production mode. Stream live flows via POST /flows/ingest using live_agent.py.",
        )
    return {"status": "disabled"}
