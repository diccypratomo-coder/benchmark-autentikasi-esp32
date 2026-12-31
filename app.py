import streamlit as st
import pandas as pd
import json
import os
import subprocess
import sys
import matplotlib.pyplot as plt
from PIL import Image

st.set_page_config(
    page_title="Dashboard Simulasi Protokol ESP32",
    page_icon="🔒",
    layout="wide"
)

st.title("🔒 Benchmark Skema Autentikasi & Key Agreement ESP32")
st.caption("Dashboard Evaluasi Kinerja dan Keamanan Simulasi Tertutup")

# Sidebar - Kontrol Eksperimen
st.sidebar.header("⚙️ Parameter Eksperimen")
reps = st.sidebar.slider("Jumlah Repetisi Benchmark", min_value=10, max_value=1000, value=100, step=10)
run_sec = st.sidebar.checkbox("Sertakan Pengujian Keamanan", value=True)

st.sidebar.divider()
if st.sidebar.button("🚀 Jalankan Simulasi Ulang", use_container_width=True):
    with st.spinner("Mengeksekusi benchmark & pengujian keamanan..."):
        try:
            # Sertakan file config experiment.yaml
            subprocess.run([
                sys.executable, "scripts/run_benchmark.py", 
                "--config", "config/experiment.yaml", 
                "--repetitions", str(reps)
            ], check=True)
            
            if run_sec:
                subprocess.run([
                    sys.executable, "scripts/run_security.py", 
                    "--config", "config/experiment.yaml"
                ], check=True)
                
            subprocess.run([sys.executable, "scripts/analyze.py"], check=True)
            subprocess.run([sys.executable, "scripts/plot.py"], check=True)
            st.sidebar.success("Simulasi Berhasil!")
            st.rerun()
        except Exception as e:
            st.sidebar.error(f"Gagal menjalankan simulasi: {e}")

# Tab Layout Utama
tab1, tab2, tab3, tab4 = st.tabs([
    "📊 Ringkasan Kinerja", 
    "🛡️ Matriks Keamanan", 
    "📈 Grafik Visualisasi", 
    "📄 Test Vectors"
])

# TAB 1: RINGKASAN KINERJA
with tab1:
    st.subheader("Hasil Pengukuran Kinerja Aktual")
    summary_path = "results/processed/summary.csv"
    
    if os.path.exists(summary_path):
        df_summary = pd.read_csv(summary_path)
        st.dataframe(df_summary, use_container_width=True)
        
        # Metric Cards (dihitung dari data, bukan hardcode)
        col1, col2, col3 = st.columns(3)
        authed = df_summary[df_summary.scheme != "x25519_anon"]
        fastest = authed.loc[authed.total_ms_median.idxmin()]
        with col1:
            st.metric("Skema Terautentikasi Tercepat", fastest.scheme, f"{fastest.total_ms_median:.4f} ms (median, total D+S)")
        with col2:
            ka = df_summary[df_summary.scheme == "x25519_ka"].iloc[0]
            st.metric("Skema dengan Forward Secrecy", "x25519_ka", f"{ka.total_ms_median:.4f} ms")
        with col3:
            st.metric("Paket Data (semua skema)", "HMAC-SHA256", f"{df_summary.data_gen_us_median.median():.1f} µs gen")
    else:
        st.info("File `results/processed/summary.csv` belum ditemukan. Silakan jalankan simulasi dulu.")

    # Statistik Hipotesis
    hypo_path = "results/processed/hypothesis_tests.json"
    if os.path.exists(hypo_path):
        st.divider()
        st.subheader("🧪 Uji Hipotesis Statistik")
        with open(hypo_path, "r") as f:
            hypo_data = json.load(f)
        st.json(hypo_data)

# TAB 2: MATRIKS KEAMANAN
with tab2:
    st.subheader("Hasil Evaluasi Keamanan (Model Dolev-Yao)")
    sec_path = "results/raw/security_results.csv"
    
    if os.path.exists(sec_path):
        df_sec = pd.read_csv(sec_path)
        
        # Filter tampilan
        scheme_filter = st.multiselect(
            "Filter Skema:", 
            options=df_sec["scheme"].unique(), 
            default=df_sec["scheme"].unique()
        )
        filtered_sec = df_sec[df_sec["scheme"].isin(scheme_filter)]
        st.dataframe(filtered_sec, use_container_width=True)
        st.markdown("**Matriks ringkas** (Lolos = serangan gagal, Rentan = serangan berhasil)")
        st.table(filtered_sec.pivot(index="scenario", columns="scheme", values="outcome"))
    else:
        st.info("`results/raw/security_results.csv` belum ada. Jalankan simulasi dulu (centang Pengujian Keamanan).")

# TAB 3: GRAFIK VISUALISASI
with tab3:
    st.subheader("Grafik Hasil Analisis untuk Bab 4 Skripsi")
    
    fig_dir = "results/figures"
    if os.path.exists(fig_dir):
        image_files = [f for f in os.listdir(fig_dir) if f.endswith('.png')]
        image_files.sort()
        
        if image_files:
            selected_img = st.selectbox("Pilih Grafik yang Ingin Dilihat:", image_files)
            img_path = os.path.join(fig_dir, selected_img)
            image = Image.open(img_path)
            st.image(image, caption=selected_img, use_container_width=True)
        else:
            st.warning("Belum ada file gambar `.png` di folder `results/figures/`.")
    else:
        st.info("Folder `results/figures/` belum dibuat.")

# TAB 4: TEST VECTORS
with tab4:
    st.subheader("Inspect Test Vector JSON (Validasi Firmware ESP32)")
    tv_dir = "test_vectors"
    
    if os.path.exists(tv_dir):
        tv_files = [f for f in os.listdir(tv_dir) if f.endswith('.json')]
        if tv_files:
            selected_tv = st.selectbox("Pilih Skema Test Vector:", tv_files)
            with open(os.path.join(tv_dir, selected_tv), "r") as f:
                tv_content = json.load(f)
            st.json(tv_content)
        else:
            st.warning("File JSON test vector belum ditemukan.")
    else:
        st.info("Folder `test_vectors/` belum ada. Jalankan `gen_test_vectors.py` dulu.")