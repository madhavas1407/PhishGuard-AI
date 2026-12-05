from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl

from pathlib import Path
import joblib
import pandas as pd

from scanner import analyze_url
from feature_extractor import extract_features

from database import (
    initialize_database,
    save_scan,
    get_history,
    get_statistics,
    delete_history
)


app = FastAPI(
    title="PhishGuard AI",
    description="AI-Powered Phishing URL Detection Platform",
    version="2.0.0"
)


# CORS Configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Load ML Model
PROJECT_DIR = Path(__file__).resolve().parent.parent
MODEL_PATH = PROJECT_DIR / "ml" / "phishing_model.pkl"

model_bundle = joblib.load(MODEL_PATH)

model = model_bundle["model"]
feature_names = model_bundle["feature_names"]


# Database initialization
@app.on_event("startup")
def startup_event():
    initialize_database()


# Request Model
class URLRequest(BaseModel):
    url: HttpUrl


# Home API
@app.get("/")
def home():
    return {
        "project": "PhishGuard AI",
        "message": "Welcome to PhishGuard AI!",
        "status": "Backend running successfully"
    }


# Health API
@app.get("/health")
def health():
    return {
        "status": "healthy",
        "application": "PhishGuard AI",
        "ml_model": "loaded",
        "database": "connected"
    }


# Basic URL Scanner
@app.post("/scan-url")
def scan_url(request: URLRequest):
    url = str(request.url)

    try:
        return analyze_url(url)

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=str(error)
        )


# URL Feature Extraction
@app.post("/extract-features")
def extract_url_features(request: URLRequest):
    url = str(request.url)

    try:
        features = extract_features(url)

        return {
            "url": url,
            "features": features
        }

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=str(error)
        )


# Machine Learning Prediction
@app.post("/predict-ml")
def predict_ml(request: URLRequest):

    url = str(request.url)

    try:
        features = extract_features(url)

        input_data = pd.DataFrame(
            [features]
        ).reindex(
            columns=feature_names,
            fill_value=0
        )

        prediction = int(
            model.predict(input_data)[0]
        )

        probabilities = model.predict_proba(input_data)[0]

        phishing_index = list(model.classes_).index(1)

        phishing_probability = float(
            probabilities[phishing_index]
        )

        probability_percent = round(
            phishing_probability * 100, 2
        )

        prediction_label = (
            "Phishing" if prediction == 1 else "Legitimate"
        )

        # Save scan to SQLite database
        save_scan(
            url,
            prediction_label,
            probability_percent
        )

        return {
            "url": url,
            "prediction": prediction_label,
            "phishing_probability": probability_percent,
            "model": "Random Forest",
            "disclaimer": (
                "Experimental model prediction. "
                "Not a guarantee of website safety."
            )
        }

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Prediction failed: {str(error)}"
        )


# Get Scan History
@app.get("/history")
def scan_history():
    try:
        return {
            "history": get_history()
        }

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=str(error)
        )


# Dashboard Statistics
@app.get("/stats")
def dashboard_statistics():
    try:
        return get_statistics()

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=str(error)
        )


# Delete Scan History
@app.delete("/history")
def clear_scan_history():
    try:
        delete_history()

        return {
            "message": "Scan history deleted successfully"
        }

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=str(error)
        )