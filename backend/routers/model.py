from fastapi import APIRouter, HTTPException
from ..models.schemas import TrainResponse, ModelInfoResponse
from ..ml import get_detector

router = APIRouter(prefix="/model", tags=["Model Management"])


@router.post("/train", response_model=TrainResponse)
async def train_model():
    """Train or retrain the ML models on sample data."""
    try:
        detector = get_detector()
        result = detector.train()
        return TrainResponse(**result)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Training failed: {str(e)}")


@router.get("/info", response_model=ModelInfoResponse)
async def model_info():
    """Get information about the current ML model."""
    detector = get_detector()
    url_info = detector.get_url_model_info()
    # Return URL model info as the primary model info
    return ModelInfoResponse(
        algorithm=url_info.get("algorithm", "Random Forest"),
        is_trained=url_info.get("is_trained", False),
        training_samples=url_info.get("training_samples"),
        features=url_info.get("features"),
        accuracy=url_info.get("accuracy"),
    )
