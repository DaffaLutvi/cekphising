from pathlib import Path

import joblib
import pandas as pd
from sklearn.metrics import accuracy_score, f1_score
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier

from features import FEATURES


PROJECT_DIR = Path(__file__).parent
DATASET_PATH = PROJECT_DIR / "Phishing_Legitimate_full.csv"
MODEL_PATH = PROJECT_DIR / "model.joblib"


def main():
    """Latih dua model dari dataset dan simpan artefak aplikasi."""
    if not DATASET_PATH.is_file():
        raise FileNotFoundError(
            f"Dataset tidak ditemukan: {DATASET_PATH}. "
            "Letakkan Phishing_Legitimate_full.csv di folder proyek."
        )

    dataset = pd.read_csv(DATASET_PATH)
    required_columns = FEATURES + ["CLASS_LABEL"]
    missing_columns = [column for column in required_columns if column not in dataset]
    if missing_columns:
        raise ValueError(f"Kolom dataset tidak lengkap: {', '.join(missing_columns)}")

    X = dataset[FEATURES]
    y = dataset["CLASS_LABEL"]
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        stratify=y,
        random_state=42,
    )

    models = {
        "rf": RandomForestClassifier(
            n_estimators=100,
            random_state=42,
            n_jobs=-1,
        ),
        "dt": DecisionTreeClassifier(random_state=42),
    }
    metrics = {}

    for model_key, model in models.items():
        model.fit(X_train, y_train)
        predictions = model.predict(X_test)
        metrics[model_key] = {
            "akurasi": round(accuracy_score(y_test, predictions) * 100, 2),
            "f1": round(f1_score(y_test, predictions) * 100, 2),
        }

    artifact = {
        "models": models,
        "metrics": metrics,
    }
    joblib.dump(artifact, MODEL_PATH)

    print("Metrik pada data uji:")
    print(
        "Random Forest — "
        f"akurasi: {metrics['rf']['akurasi']:.2f}%, "
        f"F1: {metrics['rf']['f1']:.2f}%"
    )
    print(
        "Decision Tree — "
        f"akurasi: {metrics['dt']['akurasi']:.2f}%, "
        f"F1: {metrics['dt']['f1']:.2f}%"
    )
    print(f"Model disimpan ke: {MODEL_PATH}")


if __name__ == "__main__":
    main()
