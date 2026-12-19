import config


def ask(prompt):
    if not config.GEMINI_API_KEY:
        return f"Demo response for: {prompt}"
    try:
        from google import genai
        client = genai.Client(api_key=config.GEMINI_API_KEY)
        response = client.models.generate_content(model=config.GEMINI_MODEL, contents=prompt)
        return response.text or ""
    except Exception as exc:
        raise RuntimeError("model unavailable") from exc
