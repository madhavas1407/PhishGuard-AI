import sys
import os
from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

# Project paths
PROJECT_DIR = Path(__file__).resolve().parent.parent

DATASET_PATH = PROJECT_DIR / "dataset" / "phishing_site_urls.csv"

MODEL_PATH = PROJECT_DIR / "ml" / "phishing_model.pkl"

TEMP_MODEL_PATH = PROJECT_DIR / "ml" / "phishing_model.tmp"

# Import feature extractor
sys.path.insert(0, str(PROJECT_DIR / "backend"))

from feature_extractor import extract_features


def train_model():

    print("Loading dataset...")

    data = pd.read_csv(DATASET_PATH)

    data.columns = data.columns.str.strip()

    if not {"URL", "Label"}.issubset(data.columns):
        raise ValueError("Dataset must contain URL and Label columns")

    data = data.dropna(subset=["URL", "Label"])

    data["Label"] = data["Label"].astype(str).str.strip().str.lower()

    label_mapping = {
        "good": 0,
        "bad": 1
    }

    data["label"] = data["Label"].map(label_mapping)

    data = data.dropna(subset=["label"])

    data["URL"] = data["URL"].astype(str).str.strip()

    data = data[data["URL"] != ""]

    data = data.drop_duplicates(subset=["URL"])

    print("\nDataset information:")
    print(data["label"].value_counts())

    print("\nExtracting URL features...")

    features = data["URL"].apply(extract_features)

    X = pd.DataFrame(features.tolist())

    y = data["label"].astype(int)

    print("\nFeature extraction completed!")

    # Split dataset
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        random_state=42,
        stratify=y
    )

    print("\nTraining Optimized Random Forest...")

    # Optimized model
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=18,
        min_samples_leaf=2,
        max_samples=0.8,
        random_state=42,
        class_weight="balanced",
        n_jobs=-1
    )

    model.fit(X_train, y_train)

    print("\nModel training completed!")

    # Predictions
    predictions = model.predict(X_test)

    # Evaluation
    accuracy = accuracy_score(y_test, predictions)

    print("\nModel Accuracy:")
    print(round(accuracy, 4))

    print("\nClassification Report:")

    print(
        classification_report(
            y_test,
            predictions,
            target_names=["Legitimate", "Phishing"]
        )
    )

    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, predictions))

    # Save compressed model
    print("\nSaving optimized model...")

    joblib.dump(
        {
            "model": model,
            "feature_names": list(X.columns)
        },
        TEMP_MODEL_PATH,
        compress=3
    )

    # Replace old model only after successful saving
    os.replace(TEMP_MODEL_PATH, MODEL_PATH)

    model_size = MODEL_PATH.stat().st_size / (1024 * 1024)

    print("\n================================")
    print("OPTIMIZED MODEL SAVED SUCCESSFULLY")
    print("================================")

    print(f"Model path: {MODEL_PATH}")

    print(f"Model size: {model_size:.2f} MB")

    print(f"Model accuracy: {accuracy * 100:.2f}%")

    print("\nTraining completed!")


if __name__ == "__main__":
    train_model()