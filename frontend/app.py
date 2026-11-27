import os

import requests
import streamlit as st
from components.scan_form import scan_url, scan_file
from components.result_view import show_result
from components.history_view import show_history

st.set_option("client.toolbarMode", "minimal")
st.set_page_config(
    page_title="Phishing Detector",
    page_icon="static/favicon.svg",
    layout="centered",
)

APP_CSS = """
<style>
  #stDeployButton,
  [data-testid="stToolbar"],
  [data-testid="stMainMenu"],
  [data-testid="stDecoration"] { display: none !important; }

  .block-container { padding-top: 2.25rem; padding-bottom: 3rem; max-width: 820px; }
  .app-title { font-size: 2rem; font-weight: 650; letter-spacing: -0.025em; margin: 0 0 0.15rem; }
  [data-testid="stCaptionContainer"] p { color: #64748B; }

  [data-testid="stLayoutWrapper"] > [data-testid="stVerticalBlock"] {
    border: 1px solid #E2E8F0 !important;
    border-radius: 14px !important;
    box-shadow: 0 6px 22px rgba(15, 23, 42, 0.06);
    padding: 0.25rem 0.35rem;
  }
  [data-testid="stTabs"] [role="tab"] { font-weight: 600; }
  [data-testid="stTabs"] [aria-selected="true"] { box-shadow: inset 0 -2px 0 #2563EB; }
  .stButton button[kind="primary"] {
    border-radius: 8px;
    padding: 0.5rem 1.25rem;
    background-color: #2563EB !important;
    color: #FFFFFF !important;
  }
  .stTextInput input { border-radius: 8px; }
  section[data-testid="stSidebar"] { border-right: 1px solid #E2E8F0; }

  .dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 0.55rem; vertical-align: middle; }
  .dot.bad { background: #DC2626; }
  .dot.warn { background: #D97706; }
  .dot.ok { background: #16A34A; }
  .dot.mute { background: #94A3B8; }
  .qwen-line { margin-top: 0.75rem; }
</style>
"""
st.markdown(APP_CSS, unsafe_allow_html=True)
st.markdown('<div class="app-title">Phishing Detector</div>', unsafe_allow_html=True)
st.caption("Статическая проверка URL и файлов на признаки фишинга. Ссылки не открываются.")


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
    st.sidebar.caption("API доступен")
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
    st.sidebar.caption(
        "Qwen3.5-4B доступен" if qwen_available else "Qwen3.5-4B недоступен"
    )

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
