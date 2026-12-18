import json
from typing import Set
from fastapi import WebSocket


class AlertWebSocketManager:
    def __init__(self) -> None:
        self.active_connections: Set[WebSocket] = set()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.add(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        self.active_connections.discard(websocket)

    async def broadcast(self, payload: dict) -> None:
        dead: Set[WebSocket] = set()
        message = json.dumps(payload, default=str)
        for conn in list(self.active_connections):
            try:
                await conn.send_text(message)
            except Exception:
                dead.add(conn)
        for conn in dead:
            self.active_connections.discard(conn)


ws_manager = AlertWebSocketManager()
