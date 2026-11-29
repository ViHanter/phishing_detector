import os

import requests
import streamlit as st
from components.scan_form import scan_url, scan_file
from components.result_view import show_result
from components.history_view import show_history

st.set_option("client.toolbarMode", "normal")
st.set_page_config(
    page_title="Phishing Detector",
    page_icon="static/favicon.svg",
    layout="centered",
)

APP_CSS = """
<style>
  #stDeployButton,
  [data-testid="stDecoration"] { display: none !important; }

  .block-container {
    padding-top: 2.5rem;
    padding-bottom: 3rem;
    max-width: 880px;
    font-size: 1.0625rem;
  }
  .app-title {
    font-size: 2.35rem;
    font-weight: 650;
    letter-spacing: -0.025em;
    margin: 0 0 0.25rem;
  }

  [data-testid="stMarkdownContainer"] p,
  [data-testid="stMarkdownContainer"] li {
    font-size: 1.0625rem !important;
    line-height: 1.55 !important;
  }
  [data-testid="stCaptionContainer"] p,
  [data-testid="stCaptionContainer"] {
    font-size: 1rem !important;
    line-height: 1.5 !important;
    color: #94A3B8 !important;
  }

  [data-testid="stLayoutWrapper"] > [data-testid="stVerticalBlock"] {
    border: 1px solid #334155 !important;
    border-radius: 14px !important;
    box-shadow: 0 8px 26px rgba(0, 0, 0, 0.35);
    padding: 0.4rem 0.5rem;
  }
  [data-testid="stTabs"] [role="tab"] {
    font-size: 1.0625rem;
    font-weight: 600;
    padding: 0.75rem 0.25rem;
  }
  [data-testid="stTabs"] [aria-selected="true"] { box-shadow: inset 0 -2px 0 #60A5FA; }

  .stButton button {
    font-size: 1.0625rem !important;
    min-height: 46px;
    border-radius: 8px;
  }
  .stButton button[kind="primary"] {
    background-color: #3B82F6 !important;
    color: #FFFFFF !important;
  }
  input[data-testid="stTextInputField"] {
    font-size: 1.0625rem !important;
    min-height: 44px;
    border-radius: 8px;
  }
  [data-testid="stTextInput"] label,
  [data-testid="stFileUploader"] label,
  [data-testid="stCheckbox"] label,
  section[data-testid="stSidebar"] label { font-size: 1rem !important; }
  [data-testid="stExpander"] summary { font-size: 1.0625rem; }
  section[data-testid="stSidebar"] { border-right: 1px solid #334155; }
  section[data-testid="stSidebar"] [data-testid="stCaptionContainer"] p { font-size: 1rem !important; }

  .verdict-line strong { font-size: 1.3rem; letter-spacing: -0.01em; }
  .ml-line, .qwen-line { margin-top: 0.85rem; font-size: 1.0625rem; }

  .dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 0.55rem; vertical-align: middle; }
  .dot.bad { background: #F87171; }
  .dot.warn { background: #FBBF24; }
  .dot.ok { background: #4ADE80; }
  .dot.mute { background: #94A3B8; }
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

# No standalone Qwen caption: the checkbox itself is the only control/label,
# and an unchecked box means no Qwen output is requested or displayed.
use_qwen = st.sidebar.checkbox(
    "Qwen-оценка URL",
    value=qwen_available,
    disabled=not qwen_available,
    help=(
        "Добавляет отдельный прогноз Qwen. Первый запрос может занять несколько минут."
        if qwen_available else "Qwen недоступен."
    ),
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
                    show_result(response.json(), show_qwen=use_qwen)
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
