import axios from 'axios';

const BASE = 'http://localhost:8000';

export const api = {
  health:  ()            => axios.get(`${BASE}/health`),
  stats:   ()            => axios.get(`${BASE}/stats`),
  alerts:  (params = {}) => axios.get(`${BASE}/alerts`, { params }),
  alert:   (id)          => axios.get(`${BASE}/alerts/${id}`),
  ingest:  (records)     => axios.post(`${BASE}/ingest`, { records }),
};

export const WS_URL = 'ws://localhost:8000/stream';