from pathlib import Path

import joblib
import pandas as pd
import streamlit as st

from features import FEATURES, extract


st.set_page_config(
    page_title="Deteksi Phishing URL",
    layout="centered",
    initial_sidebar_state="collapsed",
)

# Gunakan font sistem dan warna tema agar tetap terbaca di mode terang/gelap.
st.markdown(
    """
    <style>
    .block-container {
        max-width: 720px;
        padding-top: 2rem;
        padding-bottom: 2.5rem;
    }

    body {
        font-family: "Trebuchet MS", Arial, sans-serif;
    }

    h1, h2, h3 {
        font-family: Georgia, "Times New Roman", serif;
        letter-spacing: -0.025em;
    }

    .verdict-panel {
        box-sizing: border-box;
        margin: 0.5rem 0 1.5rem;
        padding: 1.5rem 1.75rem;
        border-radius: 0.75rem;
        color: #FFFFFF;
        animation: verdict-enter 420ms ease-out both;
    }

    .verdict-panel--risk {
        background: #B3261E;
    }

    .verdict-panel--safe {
        background: #0E7C66;
    }

    .verdict-kicker {
        margin: 0 0 0.65rem;
        font-size: 0.78rem;
        font-weight: 700;
        letter-spacing: 0.11em;
        text-transform: uppercase;
    }

    .verdict-panel h2 {
        margin: 0;
        color: #FFFFFF;
        font-size: clamp(2rem, 7vw, 3.25rem);
        line-height: 1.08;
    }

    @keyframes verdict-enter {
        from {
            opacity: 0;
            transform: translateY(8px);
        }
        to {
            opacity: 1;
            transform: translateY(0);
        }
    }

    @media (prefers-reduced-motion: reduce) {
        .verdict-panel {
            animation: none;
        }
    }

    @media (max-width: 480px) {
        .block-container {
            padding: 1.25rem 1rem 2rem;
        }

        .verdict-panel {
            padding: 1.25rem;
        }
    }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def load_artifacts():
    """Muat model dan metrik yang disediakan bersama aplikasi."""
    artifact_path = Path(__file__).parent / "model.joblib"
    return joblib.load(artifact_path)


def phishing_probability(model, feature_table):
    """Ambil probabilitas kelas phishing (label 1) sesuai urutan kelas model."""
    class_index = list(model.classes_).index(1)
    return float(model.predict_proba(feature_table)[0][class_index])


def render_model_result(title, model, feature_table, role):
    """Tampilkan prediksi dan peluang phishing untuk satu model."""
    prediction = int(model.predict(feature_table)[0])
    probability = phishing_probability(model, feature_table)
    is_phishing = prediction == 1

    with st.container(border=True):
        st.caption(role)
        st.subheader(title)
        if is_phishing:
            st.error("PHISHING TERDETEKSI · Label 1")
        else:
            st.success("TAMPAK AMAN · Label 0")
        st.metric("Peluang phishing", f"{probability:.2%}")
        st.progress(probability, text="Skala peluang phishing")

    return prediction, probability


artifacts = load_artifacts()
models = artifacts["models"]
metrics = artifacts["metrics"]

st.caption("DEMO SEMINAR · ANALISIS BERBASIS URL")
st.title("Pemeriksa URL Phishing")
st.write(
    "Bandingkan penilaian Random Forest dan Decision Tree. "
    "Pemeriksaan menggunakan teks URL; aplikasi tidak membuka website."
)

st.markdown("### 01 · Masukkan URL")
with st.container(border=True):
    with st.form("url_check_form"):
        url = st.text_input(
            "URL yang ingin diperiksa",
            placeholder="https://contoh.com",
            help="Masukkan URL lengkap yang diawali http:// atau https://.",
        )
        submitted = st.form_submit_button(
            "Periksa URL",
            type="primary",
            use_container_width=True,
        )

if submitted:
    if not url.lower().startswith(("http://", "https://")):
        st.error("URL tidak valid. Awali URL dengan http:// atau https://.")
    else:
        # Pertahankan urutan fitur sebagaimana ditetapkan oleh features.py.
        feature_values = extract(url)
        feature_table = pd.DataFrame(
            [{feature: feature_values[feature] for feature in FEATURES}],
            columns=FEATURES,
        )

        rf_prediction = int(models["rf"].predict(feature_table)[0])
        st.markdown("### 02 · Kesimpulan utama")
        if rf_prediction == 1:
            st.markdown(
                """
                <section class="verdict-panel verdict-panel--risk" role="status">
                    <p class="verdict-kicker">Penilaian utama · Random Forest · Label 1</p>
                    <h2>URL ini mirip phishing</h2>
                </section>
                """,
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                """
                <section class="verdict-panel verdict-panel--safe" role="status">
                    <p class="verdict-kicker">Penilaian utama · Random Forest · Label 0</p>
                    <h2>URL ini tampak aman</h2>
                </section>
                """,
                unsafe_allow_html=True,
            )

        st.markdown("### 03 · Perbandingan model")
        left_column, right_column = st.columns(2, gap="small")
        with left_column:
            rf_result = render_model_result(
                "Random Forest",
                models["rf"],
                feature_table,
                "PENILAIAN UTAMA",
            )
        with right_column:
            dt_result = render_model_result(
                "Decision Tree",
                models["dt"],
                feature_table,
                "MODEL PEMBANDING",
            )

        if rf_result[0] != dt_result[0]:
            st.warning(
                "Hasil kedua model berbeda. Gunakan hasil ini sebagai indikasi, "
                "bukan kepastian."
            )

        with st.expander("04 · Fitur yang dibaca dari URL"):
            feature_rows = pd.DataFrame(
                {
                    "Fitur": FEATURES,
                    "Nilai": [feature_values[feature] for feature in FEATURES],
                }
            )
            st.dataframe(
                feature_rows,
                hide_index=True,
                use_container_width=True,
            )

st.divider()
st.caption(
    "Akurasi uji — "
    f"Random Forest: {metrics['rf']['akurasi']:.2f}% · "
    f"Decision Tree: {metrics['dt']['akurasi']:.2f}%."
)
st.caption(
    "Data latih berasal dari tahun 2015 dan 2017. Hasil pemeriksaan adalah "
    "perkiraan, bukan jaminan keamanan."
)
