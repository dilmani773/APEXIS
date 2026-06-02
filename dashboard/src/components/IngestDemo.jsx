import React, { useState } from 'react';
import { api } from '../api/client';

export default function IngestDemo({ onIngested }) {
  const [loading, setLoading] = useState(false);
  const [result,  setResult]  = useState(null);
  const [error,   setError]   = useState(null);

  const runDemo = async () => {
    setLoading(true); setResult(null); setError(null);

    // Simulate 10 realistic log records — mix of attack and normal
    const now  = new Date().toISOString();
    const records = [
      { request_id:`demo-${Date.now()}-1`,  timestamp:now, user_id:'u_demo01', ip_address:'45.33.32.156',   method:'POST', endpoint:'/auth/login',    status_code:401, latency_ms:120,  payload_size_b:180,   user_agent:'python-requests/2.31.0',                                                  auth_method:'none',   country_code:'XX', session_id:'sess-d01', requests_in_session:1 },
      { request_id:`demo-${Date.now()}-2`,  timestamp:now, user_id:'u_demo01', ip_address:'45.33.32.156',   method:'POST', endpoint:'/auth/login',    status_code:401, latency_ms:115,  payload_size_b:175,   user_agent:'python-requests/2.31.0',                                                  auth_method:'none',   country_code:'XX', session_id:'sess-d01', requests_in_session:2 },
      { request_id:`demo-${Date.now()}-3`,  timestamp:now, user_id:'u_demo01', ip_address:'45.33.32.157',   method:'POST', endpoint:'/auth/login',    status_code:401, latency_ms:122,  payload_size_b:182,   user_agent:'python-requests/2.31.0',                                                  auth_method:'none',   country_code:'XX', session_id:'sess-d01', requests_in_session:3 },
      { request_id:`demo-${Date.now()}-4`,  timestamp:now, user_id:'u_legit01',ip_address:'54.204.34.10',   method:'GET',  endpoint:'/users/export',  status_code:200, latency_ms:3200, payload_size_b:448000, user_agent:'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0',             auth_method:'bearer', country_code:'XX', session_id:'sess-d02', requests_in_session:1 },
      { request_id:`demo-${Date.now()}-5`,  timestamp:now, user_id:'u_bot01',  ip_address:'103.21.44.55',   method:'GET',  endpoint:'/products',      status_code:200, latency_ms:22,   payload_size_b:1100,  user_agent:'Scrapy/2.11.0',                                                           auth_method:'none',   country_code:'SG', session_id:'sess-d03', requests_in_session:1 },
      { request_id:`demo-${Date.now()}-6`,  timestamp:now, user_id:'u_bot01',  ip_address:'103.21.44.55',   method:'GET',  endpoint:'/products/1234', status_code:200, latency_ms:21,   payload_size_b:1050,  user_agent:'Scrapy/2.11.0',                                                           auth_method:'none',   country_code:'SG', session_id:'sess-d03', requests_in_session:2 },
      { request_id:`demo-${Date.now()}-7`,  timestamp:now, user_id:'u_scan01', ip_address:'185.220.101.1',  method:'GET',  endpoint:'/.env',          status_code:404, latency_ms:15,   payload_size_b:120,   user_agent:'Go-http-client/1.1',                                                      auth_method:'none',   country_code:'XX', session_id:'sess-d04', requests_in_session:1 },
      { request_id:`demo-${Date.now()}-8`,  timestamp:now, user_id:'u_scan01', ip_address:'185.220.101.1',  method:'GET',  endpoint:'/admin',         status_code:404, latency_ms:14,   payload_size_b:115,   user_agent:'Go-http-client/1.1',                                                      auth_method:'none',   country_code:'XX', session_id:'sess-d04', requests_in_session:2 },
      { request_id:`demo-${Date.now()}-9`,  timestamp:now, user_id:'u_norm01', ip_address:'54.12.100.200',  method:'GET',  endpoint:'/products',      status_code:200, latency_ms:135,  payload_size_b:1200,  user_agent:'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15',         auth_method:'bearer', country_code:'US', session_id:'sess-d05', requests_in_session:1 },
      { request_id:`demo-${Date.now()}-10`, timestamp:now, user_id:'u_norm01', ip_address:'54.12.100.200',  method:'POST', endpoint:'/orders',        status_code:201, latency_ms:180,  payload_size_b:350,   user_agent:'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15',         auth_method:'bearer', country_code:'US', session_id:'sess-d05', requests_in_session:2 },
    ];

    try {
      const { data } = await api.ingest(records);
      setResult(data);
      onIngested && onIngested();
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{
      background:'var(--bg-2)', border:'1px solid var(--border)',
      borderRadius:6, padding:'14px 18px',
      display:'flex', alignItems:'center', gap:16, flexWrap:'wrap',
    }}>
      <div style={{ flex:1, minWidth:200 }}>
        <div style={{
          fontFamily:'var(--font-cond)', fontSize:'14px', fontWeight:900,
          letterSpacing:'0.12em', textTransform:'uppercase', color:'white',
          marginBottom:4,
        }}>Demo Ingest</div>
        <div style={{ fontFamily:'var(--font-cond)', fontSize:'14px', color:'white' }}>
          Send 10 sample logs (credential stuffing, exfil, scraping, normal) to the backend
        </div>
      </div>

      <button onClick={runDemo} disabled={loading} style={{
        background: loading ? 'var(--bg-3)' : 'var(--cyan)',
        color: loading ? 'var(--text-dim)' : 'var(--bg-0)',
        border:'none', borderRadius:4, padding:'8px 20px',
        fontFamily:'var(--font-mono)', fontSize:'12px', fontWeight:600,
        cursor: loading ? 'not-allowed' : 'pointer',
        letterSpacing:'0.05em', transition:'all 0.2s',
        boxShadow: loading ? 'none' : '0 0 12px var(--cyan-dim)',
      }}>
        {loading ? 'SCORING...' : 'RUN DEMO'}
      </button>

      {result && (
        <div style={{
          fontFamily:'var(--font-mono)', fontSize:'11px',
          display:'flex', gap:16, flexWrap:'wrap',
        }}>
          <span style={{ color:'var(--green)' }}>✓ {result.processed} processed</span>
          <span style={{ color: result.flagged > 0 ? 'var(--red)' : 'var(--text-sec)' }}>
            ⚑ {result.flagged} flagged
          </span>
        </div>
      )}

      {error && (
        <div style={{ fontFamily:'var(--font-mono)', fontSize:'11px', color:'var(--red)' }}>
          ✗ {error}
        </div>
      )}
    </div>
  );
}