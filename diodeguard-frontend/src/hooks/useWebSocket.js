import { useEffect, useRef, useState } from 'react';

const WS_URL = import.meta.env.VITE_WS_URL || 'ws://localhost:8000/ws/alerts';

export function useWebSocket(onMessage) {
  const [status, setStatus] = useState('reconnecting');
  const onMessageRef = useRef(onMessage);
  onMessageRef.current = onMessage;

  useEffect(() => {
    let ws = null;
    let closedByUser = false;
    let retryTimer = null;
    let pingTimer = null;

    function connect() {
      try {
        ws = new WebSocket(WS_URL);

        ws.onopen = () => {
          setStatus('connected');
          pingTimer = setInterval(() => {
            if (ws && ws.readyState === WebSocket.OPEN) {
              ws.send('ping');
            }
          }, 20000);
        };

        ws.onmessage = (event) => {
          try {
            const parsed = JSON.parse(event.data);
            if (parsed.type !== 'pong' && onMessageRef.current) {
              onMessageRef.current(parsed);
            }
          } catch {
            // ignore malformed frame
          }
        };

        ws.onerror = () => {
          setStatus('reconnecting');
        };

        ws.onclose = () => {
          setStatus('reconnecting');
          if (pingTimer) clearInterval(pingTimer);
          if (!closedByUser) {
            retryTimer = setTimeout(connect, 2500);
          }
        };
      } catch {
        setStatus('reconnecting');
        if (!closedByUser) {
          retryTimer = setTimeout(connect, 3000);
        }
      }
    }

    connect();

    return () => {
      closedByUser = true;
      if (retryTimer) clearTimeout(retryTimer);
      if (pingTimer) clearInterval(pingTimer);
      if (ws) ws.close();
    };
  }, []);

  return status;
}
