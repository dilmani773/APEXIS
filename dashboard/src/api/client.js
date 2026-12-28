import axios from 'axios';

// Falls back to the backend's actual address if REACT_APP_API_URL isn't set,
// instead of an empty string. An empty BASE only works when the frontend is
// served from the same origin as the backend (e.g. the built version on
// port 8000); it silently breaks on the dev server (port 3000/3001), since
// relative paths there resolve against the dev server itself, not the API.
export const BASE = process.env.REACT_APP_API_URL || 'http://localhost:8000';

export const api = {
  health:  ()            => axios.get(`${BASE}/health`),
  stats:   ()            => axios.get(`${BASE}/stats`),
  alerts:  (params = {}) => axios.get(`${BASE}/alerts`, { params }),
  alert:   (id)          => axios.get(`${BASE}/alerts/${id}`),
  ingest:  (records)     => axios.post(`${BASE}/ingest`, { records }),
};

export const WS_URL = BASE.replace(/^http/, 'ws') + '/stream';