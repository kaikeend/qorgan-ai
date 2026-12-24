import asyncio
from collections import defaultdict

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

router = APIRouter()
peers = defaultdict(set)
ORIGINS = [f"http://{host}:{port}" for host in ("localhost", "127.0.0.1")
           for port in (8000, 5173, 3000)]


async def publish(event):
    for key in (None, event.get("investigation_id")):
        if key is None and not event.get("investigation_id"):
            continue
        for queue in list(peers.get(key, ())):
            if queue.full():
                queue.get_nowait()
            queue.put_nowait(event)


async def listen(socket, key):
    if socket.headers.get("origin") not in [None, *ORIGINS]:
        await socket.close(code=1008)
        return
    queue = asyncio.Queue(maxsize=100)
    peers[key].add(queue)
    await socket.accept()
    closed = asyncio.create_task(socket.receive())
    outgoing = asyncio.create_task(queue.get())
    try:
        while True:
            done, _ = await asyncio.wait({closed, outgoing}, return_when=asyncio.FIRST_COMPLETED)
            if closed in done:
                if closed.result()["type"] == "websocket.disconnect":
                    break
                closed = asyncio.create_task(socket.receive())
            if outgoing in done:
                await socket.send_json(outgoing.result())
                outgoing = asyncio.create_task(queue.get())
    except (WebSocketDisconnect, RuntimeError, OSError):
        pass
    finally:
        closed.cancel()
        outgoing.cancel()
        peers[key].discard(queue)
        if not peers[key]:
            peers.pop(key, None)


@router.websocket("/ws/events")
async def events(socket: WebSocket):
    await listen(socket, None)


@router.websocket("/ws/investigations/{id}")
async def investigation_events(socket: WebSocket, id: int):
    await listen(socket, id)
