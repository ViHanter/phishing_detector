from html import escape

import streamlit as st

VERDICTS = {
    "phishing": ("ФИШИНГ", "bad"),
    "suspicious": ("ПОДОЗРИТЕЛЬНО", "warn"),
    "clean": ("ЯВНЫХ ПРИЗНАКОВ НЕ НАЙДЕНО", "ok"),
    "unknown": ("НЕ УДАЛОСЬ ОПРЕДЕЛИТЬ", "mute"),
}


def show_result(result: dict, show_qwen: bool = True):
    verdict = result.get("verdict", "unknown")
    label, tone = VERDICTS.get(verdict, (verdict.upper(), "mute"))

    with st.container(border=True):
        st.markdown(
            f'<div class="verdict-line"><span class="dot {tone}"></span><strong>{label}</strong></div>',
            unsafe_allow_html=True,
        )
        sha = result.get("sha256", "")
        st.caption(f"Тип: {result.get('type', '?')} · SHA-256: `{sha[:12]}…`")

    ml = result.get("ml")
    if ml and ml.get("model_family"):
        mp = ml.get("probability")
        mv = escape(str(ml.get("verdict", "?")))
        mtone = "warn" if ml.get("verdict") != "clean" else "ok"
        mp_text = f" · p={mp:.4f}" if isinstance(mp, (int, float)) else ""
        explanation = escape(str(ml.get("explanation_ru", "")))
        expl_text = f" — {explanation}" if explanation else ""
        st.markdown(
            f'<div class="ml-line"><span class="dot {mtone}"></span>'
            f"<strong>URL ML:</strong> {mv}{mp_text}{expl_text}</div>",
            unsafe_allow_html=True,
        )
        st.caption("Сигнал классификатора; финальный вердикт определяется правилами.")

    qwen = result.get("qwen") if show_qwen else None
    if qwen and qwen.get("available"):
        qverdict = escape(str(qwen.get("verdict", "?")))
        p = qwen.get("prob_phishing")
        note = str(qwen.get("note", ""))
        qtone = "mute" if note else ("bad" if qverdict == "phishing" else "ok")
        p_text = f" · p={p:.4f}" if isinstance(p, (int, float)) else ""
        reason = escape(str(qwen.get("reason", "")))
        reason_text = f" — {reason}" if reason else ""
        st.markdown(
            f'<div class="qwen-line"><span class="dot {qtone}"></span>'
            f"<strong>Qwen3.5-4B:</strong> {qverdict}{p_text}{reason_text}</div>",
            unsafe_allow_html=True,
        )
        st.caption(escape(note) if note else "Обоснование Qwen информационно; правила — главные.")
    elif show_qwen and qwen and qwen.get("error"):
        st.caption(f"Qwen недоступен: {str(qwen['error'])[:120]}")

    reasons = result.get("reasons", [])
    if reasons:
        with st.expander(f"Признаки ({len(reasons)})", expanded=False):
            for reason in reasons:
                st.write(
                    f"- `{reason.get('code')}` — {reason.get('level')}: "
                    f"{reason.get('evidence', '')}"
                )
            codes = {reason.get("code") for reason in reasons}
            if "ML_URL_V2_SIGNAL" in codes:
                st.caption(
                    "ML_URL_V2_SIGNAL — сигнал классического URL-классификатора; "
                    "повышает подозрение, но не подтверждает фишинг отдельно."
                )
            elif "ML_URL_SIGNAL" in codes:
                st.caption(
                    "ML_URL_SIGNAL — сигнал 8-признаковой модели; повышает подозрение, "
                    "но не подтверждает фишинг отдельно."
                )
    else:
        st.caption("Сработавших правил не обнаружено.")

    if result.get("errors"):
        st.warning("При анализе возникли ошибки: " + "; ".join(result["errors"]))
    st.caption("Статический анализ. Результат не является гарантией безопасности.")
