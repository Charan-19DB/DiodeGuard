from typing import List
from fastapi import APIRouter, Depends

from app.security import get_current_user
from models.db_models import User
from models.schemas import ModelInfoOut
from services.detection_engine import MODEL_CATALOG

router = APIRouter(prefix="/models", tags=["Models"])


@router.get("", response_model=List[ModelInfoOut])
def list_models(_: User = Depends(get_current_user)) -> List[ModelInfoOut]:
    return [ModelInfoOut(**m) for m in MODEL_CATALOG]
