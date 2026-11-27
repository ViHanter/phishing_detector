import os
import requests
import streamlit as st
from components.scan_form import scan_url, scan_file
from components.result_view import show_result
from components.history_view import show_history

st.set_page_config(page_title="Phishing Detector", page_icon="🛡️", layout="centered")
st.title("🛡️ Phishing Detector")
st.write("Проверка URL и файлов на признаки фишинга. Ссылки анализируются статически — приложение не открывает их.")
api_base = st.sidebar.text_input("Адрес API", os.getenv("API_BASE_URL", "http://localhost:8000")).rstrip("/")

try:
    health = requests.get(f"{api_base}/health", timeout=3)
    health.raise_for_status()
    health_data = health.json()
    st.sidebar.success("API доступен")
    if health_data.get("ml_model_loaded"):
        st.sidebar.success(f"ML-модель активна: {health_data.get('ml_model_version')}")
    elif health_data.get("ml_enabled"):
        st.sidebar.warning("ML включён, но обученная модель не найдена. Сначала скачайте датасет и обучите модель.")
    else:
        st.sidebar.info("ML выключен; работают правила анализа.")
except requests.RequestException:
    st.sidebar.error("API недоступен. Запустите backend.")

tab_url, tab_file, tab_history = st.tabs(["Проверить ссылку", "Проверить файл", "История"])
with tab_url:
    url = st.text_input("URL", placeholder="https://example.com/login")
    if st.button("Проверить URL", type="primary", disabled=not url.strip()):
        try:
            response = scan_url(api_base, url.strip())
            if response.ok:
                show_result(response.json())
            else:
                st.error(f"Ошибка API ({response.status_code}): {response.text}")
        except requests.RequestException as exc:
            st.error(f"Не удалось обратиться к API: {exc}")
with tab_file:
    uploaded = st.file_uploader("Выберите файл", type=None)
    if st.button("Проверить файл", type="primary", disabled=uploaded is None):
        try:
            response = scan_file(api_base, uploaded)
            if response.ok:
                show_result(response.json())
            else:
                st.error(f"Ошибка API ({response.status_code}): {response.text}")
        except requests.RequestException as exc:
            st.error(f"Не удалось обратиться к API: {exc}")
with tab_history:
    show_history(api_base)
