import joblib
from app.config.settings import MODEL_PATH
from app.utils.logger import app_logger, error_logger

def load_ml_model():
    """Load the trained machine learning model from disk."""
    try:
        model = joblib.load(MODEL_PATH)
        app_logger.info(f"Successfully loaded ML model from {MODEL_PATH}")
        return model
    except FileNotFoundError:
        error_logger.warning(f"ML Model not found at {MODEL_PATH}. Falling back to rule-based engine only.")
        return None
    except Exception as e:
        error_logger.error(f"Error loading ML model: {e}")
        return None
