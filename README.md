# Demo Deteksi Phishing URL

Aplikasi Streamlit membandingkan Random Forest dan Decision Tree menggunakan 22 fitur yang dihitung hanya dari teks URL. Model tidak membuka website yang diperiksa.

## Melatih model

Letakkan `Phishing_Legitimate_full.csv` di folder proyek, lalu jalankan:

```powershell
python -m pip install -r requirements.txt
python train_model.py
```

Skrip menghasilkan `model.joblib`, yang dibaca aplikasi saat dijalankan.

## Menjalankan aplikasi

```powershell
streamlit run app.py
```

## Batasan dan sumber data

Prediksi hanya menggunakan 22 fitur URL, bukan isi halaman, tautan, sertifikat, atau perilaku website. Data latih berasal dari tahun 2015 dan 2017, sehingga hasil adalah perkiraan dan bukan jaminan keamanan.

Sumber dataset: Tan, C. L. (2018). *Phishing Dataset for Machine Learning: Feature Evaluation*. Mendeley Data.
