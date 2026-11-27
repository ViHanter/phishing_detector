import requests
import streamlit as st

COLUMNS = ("created_at", "object_type", "verdict", "filename")


def show_history(api_base: str):
    try:
        response = requests.get(f"{api_base}/api/v1/history", timeout=10)
        response.raise_for_status()
        items = response.json().get("items", [])
        if not items:
            st.caption("История пока пуста.")
            return
        rows = [
            {column: item.get(column, "") for column in COLUMNS}
            for item in items[:10]
        ]
        st.caption("Последние 10 проверок")
        st.dataframe(rows, use_container_width=True, hide_index=True)
    except requests.RequestException as exc:
        st.warning(f"История недоступна: {exc}")
