import os

import requests
import streamlit as st
from components.scan_form import scan_url, scan_file
from components.result_view import show_result
from components.history_view import show_history

st.set_page_config(page_title="Phishing Detector", page_icon="🛡️", layout="centered")
st.title("🛡️ Phishing Detector")
st.write("Статическая проверка URL и файлов на признаки фишинга. Ссылки не открываются.")


@st.cache_data(ttl=30)
def get_json(url: str, timeout: int = 3) -> dict:
    response = requests.get(url, timeout=timeout)
    response.raise_for_status()
    return response.json()


with st.sidebar.expander("Настройки", expanded=False):
    api_base = st.text_input(
        "Адрес API",
        os.getenv("API_BASE_URL", "http://localhost:8000"),
    ).rstrip("/")

api_ok = False
try:
    health_data = get_json(f"{api_base}/health")
    api_ok = True
    st.sidebar.success("API доступен")
except requests.RequestException:
    st.sidebar.error("API недоступен")

qwen_available = False
if api_ok:
    if health_data.get("ml_model_loaded"):
        version = health_data.get("ml_model_version") or "без версии"
        st.sidebar.caption(f"URL ML: {version}")
    else:
        st.sidebar.caption("URL ML: модель не загружена")
    try:
        qwen_data = get_json(f"{api_base}/api/v1/qwen/status")
        qwen_available = bool(qwen_data.get("available"))
    except requests.RequestException:
        qwen_available = False
    if qwen_available:
        st.sidebar.success("Qwen3.5-4B доступен")
    else:
        st.sidebar.caption("Qwen3.5-4B недоступен")

use_qwen = st.sidebar.checkbox(
    "Qwen-оценка URL",
    value=qwen_available,
    disabled=not qwen_available,
    help="Добавляет отдельный прогноз Qwen. Первый запрос может занять несколько минут.",
)

tab_url, tab_file, tab_history = st.tabs(["Ссылка", "Файл", "История"])

with tab_url:
    url = st.text_input("URL", placeholder="https://...")
    if st.button("Проверить URL", type="primary", disabled=not url.strip()):
        with st.spinner("Проверяю..."):
            try:
                response = scan_url(api_base, url.strip(), include_qwen=use_qwen)
            except requests.RequestException as exc:
                st.error(f"Не удалось обратиться к API: {exc}")
            else:
                if response.ok:
                    show_result(response.json())
                else:
                    st.error(f"Ошибка API ({response.status_code}): {response.text}")

with tab_file:
    uploaded = st.file_uploader("Выберите файл", type=None)
    if st.button("Проверить файл", disabled=uploaded is None):
        with st.spinner("Проверяю..."):
            try:
                response = scan_file(api_base, uploaded)
            except requests.RequestException as exc:
                st.error(f"Не удалось обратиться к API: {exc}")
            else:
                if response.ok:
                    show_result(response.json())
                else:
                    st.error(f"Ошибка API ({response.status_code}): {response.text}")

with tab_history:
    show_history(api_base)
