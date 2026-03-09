from __future__ import annotations

import streamlit as st

from detector import PhishingDetector

st.set_page_config(page_title="Détecteur de phishing", page_icon="🛡️", layout="centered")

st.markdown(
    """
    <style>
        .block-container {
            max-width: 850px;
            padding-top: 2rem;
            padding-bottom: 2rem;
        }
        .result-box {
            padding: 1rem 1.2rem;
            border-radius: 14px;
            border: 1px solid rgba(120,120,120,0.25);
            margin-bottom: 1rem;
        }
        .small-note {
            color: #6b7280;
            font-size: 0.92rem;
        }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def load_detector() -> PhishingDetector:
    return PhishingDetector()


def severity_message(level: str, score: int) -> None:
    if level == "high":
        st.error(f"Verdict: **Phishing probable**  |  Score de risque: **{score}/100**")
    elif level == "medium":
        st.warning(f"Verdict: **Message suspect**  |  Score de risque: **{score}/100**")
    else:
        st.success(f"Verdict: **Plutôt légitime**  |  Score de risque: **{score}/100**")


def advice_block(level: str) -> None:
    if level == "high":
        st.markdown(
            """
            **Conseil immédiat**

            - Ne cliquez sur aucun lien.
            - N'ouvrez aucune pièce jointe.
            - Ne répondez pas avec des identifiants ou des infos bancaires.
            - Faites vérifier le message par l'IT ou votre responsable sécurité.
            """
        )
    elif level == "medium":
        st.markdown(
            """
            **Conseil immédiat**

            - Vérifiez l'adresse expéditeur réelle.
            - Contrôlez le domaine des liens avant de cliquer.
            - Confirmez la demande par téléphone ou canal officiel.
            """
        )
    else:
        st.markdown(
            """
            **Conseil immédiat**

            - Le message semble correct, mais gardez les réflexes de base.
            - Vérifiez toujours les liens et les pièces jointes en cas de doute.
            """
        )


def main() -> None:
    detector = load_detector()

    st.title("Détecteur de mails de phishing")
    st.caption("Interface simple, en français, pensée pour un usage bureautique ou secrétariat.")
    st.write(
        "Collez le contenu d'un email ou importez un fichier `.eml` / `.txt`. "
        "L'application analyse le message et explique pourquoi il semble risqué ou non."
    )

    source = st.radio(
        "Source du message",
        ["Coller le mail", "Importer un fichier"],
        horizontal=True,
    )

    with st.form("analysis_form"):
        message_text = ""
        filename = None

        if source == "Coller le mail":
            message_text = st.text_area(
                "Contenu du mail",
                height=280,
                placeholder=(
                    "Exemple :\n"
                    "From: support@entreprise.com\n"
                    "Subject: Vérification urgente\n\n"
                    "Bonjour, cliquez ici pour confirmer votre mot de passe..."
                ),
            )
        else:
            uploaded_file = st.file_uploader(
                "Importer un email .eml ou un texte .txt",
                type=["eml", "txt"],
            )
            if uploaded_file is not None:
                filename = uploaded_file.name
                message_text = uploaded_file.read().decode("utf-8", errors="ignore")
                st.caption(f"Fichier chargé : {filename}")

        submitted = st.form_submit_button("Analyser le message", use_container_width=True)

    if submitted:
        if not message_text.strip():
            st.warning("Ajoute un message ou un fichier avant l'analyse.")
            return

        result = detector.analyze(message_text, filename=filename)
        severity_message(result["level"], result["score"])
        st.progress(result["score"])

        col1, col2 = st.columns(2)
        col1.metric("Score règles", f"{result['rule_score']}/100")
        col2.metric("Score modèle texte", f"{result['ml_score']}/100")

        st.markdown("### Pourquoi ce verdict ?")
        if result["findings"]:
            for item in result["findings"][:8]:
                st.markdown(f"- **{item['label']}** ({item['points']} pts) : {item['details']}")
        else:
            st.markdown("- Aucun indicateur fort détecté.")

        advice_block(result["level"])

        with st.expander("Voir les détails techniques"):
            st.markdown(f"**Objet** : {result['subject']}")
            st.markdown(f"**Expéditeur** : {result['from']}")
            st.markdown(f"**Reply-To** : {result['reply_to']}")
            st.markdown(f"**Return-Path** : {result['return_path']}")
            st.markdown(f"**Liens détectés** : {len(result['urls'])}")
            if result["urls"]:
                for url in result["urls"][:10]:
                    st.code(url)
            st.markdown(f"**Pièces jointes détectées** : {', '.join(result['attachments']) if result['attachments'] else 'Aucune'}")
            st.markdown("**Aperçu du contenu**")
            st.code(result["body_preview"])

    st.markdown("---")
    st.markdown(
        "<div class='small-note'>"
        "Ce projet est volontairement simple visuellement, mais il applique de vraies règles d'analyse "
        "et un modèle local de classification texte. Ce n'est pas un antivirus miracle, juste un outil utile."
        "</div>",
        unsafe_allow_html=True,
    )


if __name__ == "__main__":
    main()
