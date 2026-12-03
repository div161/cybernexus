import os
from dotenv import load_dotenv
from google import genai
from google.genai import types

load_dotenv()
MODEL = "gemini-3.5-flash"
client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))

def get_domain_age_days(domain: str) -> int:
    """Return how many days ago a domain was registered."""
    return 3

reply = client.models.generate_content(
    model=MODEL,
    contents="How old is bescom-bill-update.in? Use the tool.",
    config=types.GenerateContentConfig(tools=[get_domain_age_days]),
)
print(reply.text)