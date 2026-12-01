"""Cloud LLM provider using the official Groq SDK."""

import os
from groq import Groq, RateLimitError
from src.agents.llm.base import LLMProvider


class CloudLLMProvider(LLMProvider):
    """Cloud LLM provider via Groq."""

    def __init__(
        self,
        api_token: str | None = None,
        model: str = "qwen/qwen3.8-27b",
    ):
        self.api_token = (
            api_token
            or os.getenv("GROQ_API_TOKEN")
            or os.getenv("GROQ_API_KEY")
        )
        self.model = model

    def is_available(self) -> bool:
        return bool(
            self.api_token
            and self.api_token.startswith("gsk_")
        )

    def generate(self, prompt: str) -> str:
        if not self.is_available():
            raise RuntimeError(
                "GROQ_API_TOKEN manquant ou invalide."
            )

        client = Groq(
            api_key=self.api_token,
            max_retries=0,
            timeout=60.0,
        )

        try:
            response = client.chat.completions.create(
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are a cybersecurity expert assistant. "
                            "Follow the requested structure and report "
                            "verified facts only."
                        ),
                    },
                    {"role": "user", "content": prompt},
                ],
                model=self.model,
                temperature=0.2,
                max_tokens=768,
            )
        except RateLimitError as error:
            raise RuntimeError(
                "Quota Groq temporairement atteint (429). "
                "Attends le renouvellement du quota avant de réessayer. "
                "Aucune nouvelle requête automatique n'a été envoyée."
            ) from error
        except Exception as error:
            raise RuntimeError(
                f"Erreur lors de l'appel Groq : {error}"
            ) from error

        message = response.choices[0].message
        content = getattr(message, "content", "") or ""

        if not content.strip():
            raise ValueError("Groq a retourné une réponse vide.")

        return content.strip()
