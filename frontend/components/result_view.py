import streamlit as st

VERDICTS = {
    "phishing": ("ФИШИНГ", "🔴"),
    "suspicious": ("ПОДОЗРИТЕЛЬНО", "🟠"),
    "clean": ("ЯВНЫХ ПРИЗНАКОВ НЕ НАЙДЕНО", "🟢"),
    "unknown": ("НЕ УДАЛОСЬ ОПРЕДЕЛИТЬ", "⚪"),
}


def show_result(result: dict):
    verdict = result.get("verdict", "unknown")
    label, icon = VERDICTS.get(verdict, (verdict.upper(), "⚪"))

    with st.container(border=True):
        st.markdown(f"**{icon} {label}**")
        sha = result.get("sha256", "")
        st.caption(f"Тип: {result.get('type', '?')} · SHA-256: `{sha[:12]}…`")

    qwen = result.get("qwen")
    if qwen and qwen.get("available"):
        qverdict = qwen.get("verdict", "?")
        p = qwen.get("prob_phishing")
        icon = "🔴" if qverdict == "phishing" else "🟢"
        p_text = f" · p={p:.4f}" if isinstance(p, (int, float)) else ""
        st.markdown(f"{icon} **Qwen3.5-4B:** {qverdict}{p_text}")
        st.caption("URL-модель может повысить чистый вердикт до подозрительного; правила остаются главными.")
    elif qwen and qwen.get("error"):
        st.caption(f"Qwen недоступен: {str(qwen['error'])[:120]}")

    reasons = result.get("reasons", [])
    if reasons:
        with st.expander(f"Признаки ({len(reasons)})", expanded=False):
            for reason in reasons:
                st.write(
                    f"- `{reason.get('code')}` — {reason.get('level')}: "
                    f"{reason.get('evidence', '')}"
                )
            if any(reason.get("code") == "ML_URL_SIGNAL" for reason in reasons):
                st.caption(
                    "ML_URL_SIGNAL — сигнал 8-признаковой модели; повышает подозрение, "
                    "но не подтверждает фишинг отдельно."
                )
    else:
        st.caption("Сработавших правил не обнаружено.")

    if result.get("errors"):
        st.warning("При анализе возникли ошибки: " + "; ".join(result["errors"]))
    st.caption("Статический анализ. Результат не является гарантией безопасности.")
