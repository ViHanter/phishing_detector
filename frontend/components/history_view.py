import requests
import streamlit as st


def show_history(api_base: str):
    try:
        response = requests.get(f"{api_base}/api/v1/history", timeout=10)
        response.raise_for_status()
        items = response.json().get("items", [])
        if items:
            st.dataframe(items, use_container_width=True, hide_index=True)
        else:
            st.caption("История пока пуста.")
    except requests.RequestException as exc:
        st.warning(f"История недоступна: {exc}")
