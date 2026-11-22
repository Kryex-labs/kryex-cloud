"""Kryex Chat v2: chat without a machine (design: kryex-chat-v2/CHAT-V2-DESIGN.md).

    api.py     /v1/chat/* routes (signed-in: the Kryex licence, desktop or web)
    engine.py  one turn: model -> tools -> model, through the gateway's own checks (gateway._chat_completions)
    tools.py   what a chat may use: web_research (search / read a link), artifacts, the person's attached files
    store.py   conversations, artifacts and files in Cloud Storage (a folder on disk for tests and development)
    index.py   the small database index (titles, dates, flags; migration 091)
"""
