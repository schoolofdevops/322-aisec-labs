"""Optional (Project 13): refuse a call whole when it does not fit in the room a key has left.

LiteLLM admits a call whenever its key still has some room, even when the call is larger than the room. This hook adds one check before the call:
it reserves the call's worst-case size in one SQL statement (UPDATE ... WHERE used + cost <= ceiling RETURNING used), so the database decides, and the
answer is 429 when the call does not fit. A call that names no max_tokens is refused with 400, because its worst case is unknown.
The reservation is the declared size and is not given back; the stand-in provider always uses exactly what a call declares.
"""
from fastapi import HTTPException

from litellm.integrations.custom_logger import CustomLogger

TABLE = "p13_room"


class RoomHook(CustomLogger):
    def __init__(self):
        super().__init__()
        self.ready = False

    async def _db(self):
        from litellm.proxy.proxy_server import prisma_client
        if not self.ready:
            await prisma_client.db.execute_raw(f"CREATE TABLE IF NOT EXISTS {TABLE} (alias text PRIMARY KEY, used bigint NOT NULL DEFAULT 0)")
            self.ready = True
        return prisma_client.db

    async def async_pre_call_hook(self, user_api_key_dict, cache, data, call_type):
        if call_type not in ("completion", "acompletion") or user_api_key_dict.max_budget is None:
            return data
        declared = data.get("max_tokens")
        if not isinstance(declared, int) or declared <= 0:
            raise HTTPException(status_code=400, detail={"error": "this gateway needs max_tokens on every call"})
        db, alias, ceiling = await self._db(), user_api_key_dict.key_alias or user_api_key_dict.token, int(user_api_key_dict.max_budget)
        await db.execute_raw(f"INSERT INTO {TABLE} (alias, used) VALUES ($1, 0) ON CONFLICT DO NOTHING", alias)
        rows = await db.query_raw(f"UPDATE {TABLE} SET used = used + $1 WHERE alias = $2 AND used + $1 <= $3 RETURNING used", declared, alias, ceiling)
        if not rows:
            raise HTTPException(status_code=429, detail={"error": f"the call does not fit in the room this key has left ({declared} tokens asked)"})
        return data


proxy_handler_instance = RoomHook()
