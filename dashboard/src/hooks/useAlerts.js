import { useEffect, useRef, useCallback } from 'react';
import { WS_URL } from '../api/client';

export function useAlertStream(onAlert) {
  const ws        = useRef(null);
  const pingTimer = useRef(null);

  const connect = useCallback(() => {
    if (ws.current?.readyState === WebSocket.OPEN) return;

    ws.current = new WebSocket(WS_URL);

    ws.current.onopen = () => {
      console.log('[ws] connected');
      // Keep alive ping every 20s
      pingTimer.current = setInterval(() => {
        if (ws.current?.readyState === WebSocket.OPEN)
          ws.current.send('ping');
      }, 20000);
    };

    ws.current.onmessage = (e) => {
      try {
        const msg = JSON.parse(e.data);
        if (msg.type === 'alert') onAlert(msg.data);
      } catch (_) {}
    };

    ws.current.onclose = () => {
      console.log('[ws] disconnected — reconnecting in 3s');
      clearInterval(pingTimer.current);
      setTimeout(connect, 3000);
    };

    ws.current.onerror = () => ws.current?.close();
  }, [onAlert]);

  useEffect(() => {
    connect();
    return () => {
      clearInterval(pingTimer.current);
      ws.current?.close();
    };
  }, [connect]);
}