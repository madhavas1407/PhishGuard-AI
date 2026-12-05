import os
from pathlib import Path

import joblib
import pandas as pd

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl

from backend.scanner import analyze_url
from backend.feature_extractor import extract_features

from backend.database import (
    initialize_database,
    save_scan,
    get_history,
    get_statistics,
    delete_history
)


# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

app = FastAPI(
    title="PhishGuard AI",
    description="AI-Powered Phishing URL Detection Platform",
    version="2.0.0"
)


# --------------------------------------------------
# CORS CONFIGURATION
# --------------------------------------------------

frontend_urls = os.getenv("FRONTEND_URL", "")

allowed_origins = [
    "http://localhost:5173"
]

if frontend_urls:
    allowed_origins.extend(
        url.strip()
        for url in frontend_urls.split(",")
        if url.strip()
    )

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type"]
)


# --------------------------------------------------
# LOAD MACHINE LEARNING MODEL
# --------------------------------------------------

PROJECT_DIR = Path(__file__).resolve().parent.parent

MODEL_PATH = PROJECT_DIR / "ml" / "phishing_model.pkl"

if not MODEL_PATH.exists():
    raise FileNotFoundError(
        f"ML model not found: {MODEL_PATH}"
    )

model_bundle = joblib.load(MODEL_PATH)

model = model_bundle["model"]

feature_names = model_bundle["feature_names"]


# --------------------------------------------------
# DATABASE INITIALIZATION
# --------------------------------------------------

@app.on_event("startup")
def startup_event():
    initialize_database()


# --------------------------------------------------
# REQUEST MODEL
# --------------------------------------------------

class URLRequest(BaseModel):
    url: HttpUrl


# --------------------------------------------------
# HOME API
# --------------------------------------------------

@app.get("/")
def home():

    return {
        "project": "PhishGuard AI",
        "message": "Welcome to PhishGuard AI!",
        "status": "Backend running successfully"
    }


# --------------------------------------------------
# HEALTH CHECK API
# --------------------------------------------------

@app.get("/health")
def health():

    return {
        "status": "healthy",
        "application": "PhishGuard AI",
        "ml_model": "loaded",
        "database": "connected"
    }


# --------------------------------------------------
# BASIC URL SCANNER
# --------------------------------------------------

@app.post("/scan-url")
def scan_url(request: URLRequest):

    url = str(request.url)

    try:
        return analyze_url(url)

    except Exception as error:

        raise HTTPException(
            status_code=500,
            detail=f"URL scanning failed: {str(error)}"
        )


# --------------------------------------------------
# URL FEATURE EXTRACTION
# --------------------------------------------------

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
            detail=f"Feature extraction failed: {str(error)}"
        )


# --------------------------------------------------
# MACHINE LEARNING PREDICTION
# --------------------------------------------------

@app.post("/predict-ml")
def predict_ml(request: URLRequest):

    url = str(request.url)

    try:

        # Extract URL features
        features = extract_features(url)

        # Prepare model input
        input_data = pd.DataFrame(
            [features]
        ).reindex(
            columns=feature_names,
            fill_value=0
        )

        # Predict URL classification
        prediction = int(
            model.predict(input_data)[0]
        )

        # Calculate phishing probability
        probabilities = model.predict_proba(
            input_data
        )[0]

        phishing_index = list(
            model.classes_
        ).index(1)

        phishing_probability = float(
            probabilities[phishing_index]
        )

        probability_percent = round(
            phishing_probability * 100,
            2
        )

        prediction_label = (
            "Phishing"
            if prediction == 1
            else "Legitimate"
        )

        # Save prediction in database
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


# --------------------------------------------------
# SCAN HISTORY API
# --------------------------------------------------

@app.get("/history")
def scan_history():

    try:

        return {
            "history": get_history()
        }

    except Exception as error:

        raise HTTPException(
            status_code=500,
            detail=f"History retrieval failed: {str(error)}"
        )


# --------------------------------------------------
# DASHBOARD STATISTICS API
# --------------------------------------------------

@app.get("/stats")
def dashboard_statistics():

    try:

        return get_statistics()

    except Exception as error:

        raise HTTPException(
            status_code=500,
            detail=f"Statistics retrieval failed: {str(error)}"
        )


# --------------------------------------------------
# DELETE SCAN HISTORY API
# --------------------------------------------------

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
            detail=f"History deletion failed: {str(error)}"
        )