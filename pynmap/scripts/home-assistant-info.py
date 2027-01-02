"""
Home Assistant: sposoby logowania i czy instalacja jest dokończona.

Dopóki nikt nie założył konta, może to zrobić każdy, kto pierwszy otworzy stronę,
i zostaje właścicielem. Wersji Home Assistant bez logowania nie podaje.
"""

from pynmap.scripting import http

CATEGORIES = ("default", "discovery", "safe")

portrule = http


async def action(host, port, net):
    if "<title>Home Assistant</title>" not in (await net.http_get("/")).text:
        return None                              # innych serwerów WWW o nic nie pytamy
    net.identify_app("Home Assistant", cpe="cpe:/a:home-assistant:home-assistant")
    steps = (await net.http_get("/api/onboarding")).json()
    if isinstance(steps, list) and any(step == {"step": "user", "done": False} for step in steps):
        return {"WARNING": "Not set up yet: whoever opens it first becomes the owner"}
    login = (await net.http_get("/auth/providers")).json()
    # w starszych wersjach jest to od razu lista
    providers = login.get("providers") if isinstance(login, dict) else login
    if not isinstance(providers, list):
        return "Home Assistant"
    providers = [provider for provider in providers if isinstance(provider, dict)]
    trusted = any(provider.get("type") == "trusted_networks" for provider in providers)
    return {
        "Login methods": [str(provider.get("name")) for provider in providers],
        "WARNING": "No password needed from this address (trusted_networks)" if trusted else None,
    }
