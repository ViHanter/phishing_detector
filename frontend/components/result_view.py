import streamlit as st


def show_result(result: dict):
    verdict = result.get("verdict", "unknown")
    labels = {"phishing": "ФИШИНГ", "suspicious": "ПОДОЗРИТЕЛЬНО", "clean": "ЯВНЫХ ПРИЗНАКОВ НЕ НАЙДЕНО", "unknown": "НЕ УДАЛОСЬ ОПРЕДЕЛИТЬ"}
    st.subheader(labels.get(verdict, verdict.upper()))
    st.caption(f"Тип: {result.get('type')} · SHA-256: {result.get('sha256', '')}")
    reasons = result.get("reasons", [])
    if reasons:
        st.markdown("**Обнаруженные признаки**")
        for reason in reasons:
            st.write(f"- `{reason.get('code')}` — {reason.get('level')}: {reason.get('evidence', '')}")
    else:
        st.write("Сработавших правил не обнаружено.")
    if any(reason.get("code") == "ML_URL_SIGNAL" for reason in reasons):
        st.caption("Дополнительный сигнал URL-only ML-модели. Он повышает уровень подозрения, но не подтверждает фишинг самостоятельно.")
    if result.get("errors"):
        st.warning("При анализе возникли ошибки: " + "; ".join(result["errors"]))
    st.info("Результат автоматического статического анализа не является гарантией безопасности файла или сайта.")
