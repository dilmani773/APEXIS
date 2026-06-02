import React, { useState } from 'react';
import { api } from '../api/client';

// ── Realistic demo records covering all 6 attack types ──────────────────────

function buildDemoRecords() {
  const now  = Date.now();
  const ts   = (offsetSec = 0) =>
    new Date(now - offsetSec * 1000).toISOString();
  let idx = 0;
  const id = (tag) => `demo-${tag}-${now}-${++idx}`;

  return [

    // ── 1. CREDENTIAL STUFFING (6 records) ──────────────────────────────
    // Rotating IPs, bot UA, all POST /auth/login, high 401 rate
    { request_id: id('cs'), timestamp: ts(310), user_id: 'anon_f3a2b1c0', ip_address: '45.33.32.156', method: 'POST', endpoint: '/auth/login',   status_code: 401, latency_ms: 112, payload_size_b: 178,   user_agent: 'python-requests/2.31.0',  auth_method: 'none',   country_code: 'XX', session_id: 'sess-cs1', requests_in_session: 1 },
    { request_id: id('cs'), timestamp: ts(309), user_id: 'anon_c1d2e3f4', ip_address: '45.33.32.157', method: 'POST', endpoint: '/auth/login',   status_code: 401, latency_ms: 108, payload_size_b: 182,   user_agent: 'python-requests/2.31.0',  auth_method: 'none',   country_code: 'XX', session_id: 'sess-cs1', requests_in_session: 2 },
    { request_id: id('cs'), timestamp: ts(308), user_id: 'anon_a5b6c7d8', ip_address: '45.33.32.158', method: 'POST', endpoint: '/auth/login',   status_code: 401, latency_ms: 119, payload_size_b: 175,   user_agent: 'python-requests/2.31.0',  auth_method: 'none',   country_code: 'XX', session_id: 'sess-cs1', requests_in_session: 3 },
    { request_id: id('cs'), timestamp: ts(307), user_id: 'anon_e9f0a1b2', ip_address: '45.33.32.159', method: 'POST', endpoint: '/auth/login',   status_code: 401, latency_ms: 115, payload_size_b: 180,   user_agent: 'python-requests/2.31.0',  auth_method: 'none',   country_code: 'XX', session_id: 'sess-cs1', requests_in_session: 4 },
    { request_id: id('cs'), timestamp: ts(306), user_id: 'anon_c3d4e5f6', ip_address: '45.33.32.160', method: 'POST', endpoint: '/auth/login',   status_code: 401, latency_ms: 122, payload_size_b: 177,   user_agent: 'python-requests/2.31.0',  auth_method: 'none',   country_code: 'XX', session_id: 'sess-cs1', requests_in_session: 5 },
    { request_id: id('cs'), timestamp: ts(305), user_id: 'anon_g7h8i9j0', ip_address: '45.33.32.161', method: 'POST', endpoint: '/auth/login',   status_code: 200, latency_ms: 145, payload_size_b: 420,   user_agent: 'python-requests/2.31.0',  auth_method: 'bearer', country_code: 'XX', session_id: 'sess-cs1', requests_in_session: 6 },

    // ── 2. DATA EXFILTRATION (4 records) ────────────────────────────────
    // Valid-looking user, huge payloads, sensitive endpoints, slow latency
    { request_id: id('ex'), timestamp: ts(280), user_id: 'u_legit01',    ip_address: '54.204.34.10',  method: 'GET',  endpoint: '/users/export',  status_code: 200, latency_ms: 3840, payload_size_b: 487200, user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36', auth_method: 'bearer', country_code: 'XX', session_id: 'sess-ex1', requests_in_session: 1 },
    { request_id: id('ex'), timestamp: ts(265), user_id: 'u_legit01',    ip_address: '54.204.34.10',  method: 'GET',  endpoint: '/payments/all',  status_code: 200, latency_ms: 4120, payload_size_b: 612800, user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36', auth_method: 'bearer', country_code: 'XX', session_id: 'sess-ex1', requests_in_session: 2 },
    { request_id: id('ex'), timestamp: ts(250), user_id: 'u_legit01',    ip_address: '54.204.34.10',  method: 'GET',  endpoint: '/analytics/revenue', status_code: 200, latency_ms: 2980, payload_size_b: 358400, user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36', auth_method: 'bearer', country_code: 'XX', session_id: 'sess-ex1', requests_in_session: 3 },
    { request_id: id('ex'), timestamp: ts(235), user_id: 'u_legit02',    ip_address: '54.204.34.11',  method: 'GET',  endpoint: '/users/export',  status_code: 200, latency_ms: 3650, payload_size_b: 524800, user_agent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15',          auth_method: 'bearer', country_code: 'XX', session_id: 'sess-ex2', requests_in_session: 1 },

    // ── 3. BOT SCRAPING (6 records) ─────────────────────────────────────
    // Scrapy UA, perfect cadence, sequential product catalogue hits
    { request_id: id('bs'), timestamp: ts(220), user_id: 'bot_sc1a2b3c', ip_address: '103.21.44.55',  method: 'GET',  endpoint: '/products',       status_code: 200, latency_ms: 21, payload_size_b: 1082,  user_agent: 'Scrapy/2.11.0 (+https://scrapy.org)',             auth_method: 'none',   country_code: 'SG', session_id: 'sess-bs1', requests_in_session: 1 },
    { request_id: id('bs'), timestamp: ts(219), user_id: 'bot_sc1a2b3c', ip_address: '103.21.44.55',  method: 'GET',  endpoint: '/products/14521', status_code: 200, latency_ms: 19, payload_size_b: 1055,  user_agent: 'Scrapy/2.11.0 (+https://scrapy.org)',             auth_method: 'none',   country_code: 'SG', session_id: 'sess-bs1', requests_in_session: 2 },
    { request_id: id('bs'), timestamp: ts(218), user_id: 'bot_sc1a2b3c', ip_address: '103.21.44.55',  method: 'GET',  endpoint: '/products/14522', status_code: 200, latency_ms: 22, payload_size_b: 1071,  user_agent: 'Scrapy/2.11.0 (+https://scrapy.org)',             auth_method: 'none',   country_code: 'SG', session_id: 'sess-bs1', requests_in_session: 3 },
    { request_id: id('bs'), timestamp: ts(217), user_id: 'bot_sc1a2b3c', ip_address: '103.21.44.55',  method: 'GET',  endpoint: '/products/search',status_code: 200, latency_ms: 20, payload_size_b: 2340,  user_agent: 'Scrapy/2.11.0 (+https://scrapy.org)',             auth_method: 'none',   country_code: 'SG', session_id: 'sess-bs1', requests_in_session: 4 },
    { request_id: id('bs'), timestamp: ts(216), user_id: 'bot_sc1a2b3c', ip_address: '103.21.44.55',  method: 'GET',  endpoint: '/products/14523', status_code: 200, latency_ms: 18, payload_size_b: 1044,  user_agent: 'Scrapy/2.11.0 (+https://scrapy.org)',             auth_method: 'none',   country_code: 'SG', session_id: 'sess-bs1', requests_in_session: 5 },
    { request_id: id('bs'), timestamp: ts(215), user_id: 'bot_sc1a2b3c', ip_address: '103.21.44.55',  method: 'GET',  endpoint: '/products/14524', status_code: 200, latency_ms: 21, payload_size_b: 1067,  user_agent: 'Scrapy/2.11.0 (+https://scrapy.org)',             auth_method: 'none',   country_code: 'SG', session_id: 'sess-bs1', requests_in_session: 6 },

    // ── 4. RATE LIMIT ABUSE (5 records) ─────────────────────────────────
    // Very fast requests, high 429 rate, IP rotation
    { request_id: id('rl'), timestamp: ts(200), user_id: 'rla_x9y8z7w6', ip_address: '185.220.101.5', method: 'POST', endpoint: '/orders',         status_code: 429, latency_ms: 8,  payload_size_b: 95,    user_agent: 'axios/1.4.0',                                     auth_method: 'bearer', country_code: 'DE', session_id: 'sess-rl1', requests_in_session: 1 },
    { request_id: id('rl'), timestamp: ts(199), user_id: 'rla_x9y8z7w6', ip_address: '185.220.101.5', method: 'POST', endpoint: '/orders',         status_code: 429, latency_ms: 7,  payload_size_b: 95,    user_agent: 'axios/1.4.0',                                     auth_method: 'bearer', country_code: 'DE', session_id: 'sess-rl1', requests_in_session: 2 },
    { request_id: id('rl'), timestamp: ts(198), user_id: 'rla_x9y8z7w6', ip_address: '185.220.101.6', method: 'POST', endpoint: '/orders',         status_code: 429, latency_ms: 6,  payload_size_b: 95,    user_agent: 'axios/1.4.0',                                     auth_method: 'bearer', country_code: 'DE', session_id: 'sess-rl1', requests_in_session: 3 },
    { request_id: id('rl'), timestamp: ts(197), user_id: 'rla_x9y8z7w6', ip_address: '185.220.101.6', method: 'POST', endpoint: '/orders',         status_code: 200, latency_ms: 145, payload_size_b: 380,  user_agent: 'axios/1.4.0',                                     auth_method: 'bearer', country_code: 'DE', session_id: 'sess-rl1', requests_in_session: 4 },
    { request_id: id('rl'), timestamp: ts(196), user_id: 'rla_x9y8z7w6', ip_address: '185.220.101.7', method: 'POST', endpoint: '/orders',         status_code: 429, latency_ms: 7,  payload_size_b: 95,    user_agent: 'axios/1.4.0',                                     auth_method: 'bearer', country_code: 'DE', session_id: 'sess-rl1', requests_in_session: 5 },

    // ── 5. ENDPOINT SCANNING (6 records) ────────────────────────────────
    // Go HTTP client, sequential 404s, probing sensitive paths
    { request_id: id('sc'), timestamp: ts(180), user_id: 'scan_h1i2j3k4', ip_address: '185.220.101.1', method: 'GET',  endpoint: '/.env',           status_code: 404, latency_ms: 12, payload_size_b: 118,   user_agent: 'Go-http-client/1.1',                              auth_method: 'none',   country_code: 'XX', session_id: 'sess-sc1', requests_in_session: 1 },
    { request_id: id('sc'), timestamp: ts(179), user_id: 'scan_h1i2j3k4', ip_address: '185.220.101.1', method: 'GET',  endpoint: '/admin',          status_code: 404, latency_ms: 11, payload_size_b: 115,   user_agent: 'Go-http-client/1.1',                              auth_method: 'none',   country_code: 'XX', session_id: 'sess-sc1', requests_in_session: 2 },
    { request_id: id('sc'), timestamp: ts(178), user_id: 'scan_h1i2j3k4', ip_address: '185.220.101.1', method: 'GET',  endpoint: '/graphql',        status_code: 404, latency_ms: 13, payload_size_b: 112,   user_agent: 'Go-http-client/1.1',                              auth_method: 'none',   country_code: 'XX', session_id: 'sess-sc1', requests_in_session: 3 },
    { request_id: id('sc'), timestamp: ts(177), user_id: 'scan_h1i2j3k4', ip_address: '185.220.101.1', method: 'GET',  endpoint: '/backup',         status_code: 404, latency_ms: 10, payload_size_b: 110,   user_agent: 'Go-http-client/1.1',                              auth_method: 'none',   country_code: 'XX', session_id: 'sess-sc1', requests_in_session: 4 },
    { request_id: id('sc'), timestamp: ts(176), user_id: 'scan_h1i2j3k4', ip_address: '185.220.101.1', method: 'GET',  endpoint: '/config',         status_code: 404, latency_ms: 11, payload_size_b: 113,   user_agent: 'Go-http-client/1.1',                              auth_method: 'none',   country_code: 'XX', session_id: 'sess-sc1', requests_in_session: 5 },
    { request_id: id('sc'), timestamp: ts(175), user_id: 'scan_h1i2j3k4', ip_address: '185.220.101.1', method: 'GET',  endpoint: '/admin/tokens',   status_code: 403, latency_ms: 14, payload_size_b: 140,   user_agent: 'Go-http-client/1.1',                              auth_method: 'none',   country_code: 'XX', session_id: 'sess-sc1', requests_in_session: 6 },

    // ── 6. TOKEN ABUSE (3 records) ───────────────────────────────────────
    // Legitimate-looking user ID, valid bearer, foreign XX IP, sensitive endpoints
    { request_id: id('ta'), timestamp: ts(150), user_id: 'u_admin03',    ip_address: '91.108.4.200',  method: 'GET',  endpoint: '/admin/users',    status_code: 200, latency_ms: 320, payload_size_b: 8400,  user_agent: 'Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0',  auth_method: 'bearer', country_code: 'XX', session_id: 'sess-ta1', requests_in_session: 1 },
    { request_id: id('ta'), timestamp: ts(142), user_id: 'u_admin03',    ip_address: '91.108.4.200',  method: 'GET',  endpoint: '/admin/logs',     status_code: 200, latency_ms: 280, payload_size_b: 12600, user_agent: 'Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0',  auth_method: 'bearer', country_code: 'XX', session_id: 'sess-ta1', requests_in_session: 2 },
    { request_id: id('ta'), timestamp: ts(134), user_id: 'u_admin03',    ip_address: '91.108.4.200',  method: 'GET',  endpoint: '/admin/tokens',   status_code: 200, latency_ms: 245, payload_size_b: 3200,  user_agent: 'Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0',  auth_method: 'bearer', country_code: 'XX', session_id: 'sess-ta1', requests_in_session: 3 },

    // ── 7. NORMAL TRAFFIC (5 records) ───────────────────────────────────
    // Real browser UAs, known geo, varied endpoints, healthy status codes
    { request_id: id('ok'), timestamp: ts(120), user_id: 'u_norm_alice', ip_address: '54.12.100.200', method: 'GET',  endpoint: '/products',       status_code: 200, latency_ms: 138, payload_size_b: 1240,  user_agent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15', auth_method: 'bearer', country_code: 'US', session_id: 'sess-ok1', requests_in_session: 1 },
    { request_id: id('ok'), timestamp: ts(110), user_id: 'u_norm_alice', ip_address: '54.12.100.200', method: 'POST', endpoint: '/orders',         status_code: 201, latency_ms: 184, payload_size_b: 362,   user_agent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15', auth_method: 'bearer', country_code: 'US', session_id: 'sess-ok1', requests_in_session: 2 },
    { request_id: id('ok'), timestamp: ts(100), user_id: 'u_norm_bob',   ip_address: '13.234.56.78',  method: 'GET',  endpoint: '/auth/me',        status_code: 200, latency_ms: 95,  payload_size_b: 480,   user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0',        auth_method: 'bearer', country_code: 'IN', session_id: 'sess-ok2', requests_in_session: 1 },
    { request_id: id('ok'), timestamp: ts(90),  user_id: 'u_norm_bob',   ip_address: '13.234.56.78',  method: 'GET',  endpoint: '/products/search',status_code: 200, latency_ms: 142, payload_size_b: 2180,  user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0',        auth_method: 'bearer', country_code: 'IN', session_id: 'sess-ok2', requests_in_session: 2 },
    { request_id: id('ok'), timestamp: ts(80),  user_id: 'u_norm_carol', ip_address: '51.68.92.10',   method: 'GET',  endpoint: '/orders',         status_code: 200, latency_ms: 121, payload_size_b: 1840,  user_agent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148',                  auth_method: 'bearer', country_code: 'GB', session_id: 'sess-ok3', requests_in_session: 1 },
  ];
}

// ── Attack type labels for the progress display ───────────────────────────────

const ATTACK_GROUPS = [
  { key: 'cs', label: 'Credential Stuffing', count: 6, color: 'var(--red)' },
  { key: 'ex', label: 'Data Exfiltration',   count: 4, color: 'var(--red)' },
  { key: 'bs', label: 'Bot Scraping',        count: 6, color: 'var(--orange)' },
  { key: 'rl', label: 'Rate Limit Abuse',    count: 5, color: 'var(--orange)' },
  { key: 'sc', label: 'Endpoint Scanning',   count: 6, color: 'var(--yellow)' },
  { key: 'ta', label: 'Token Abuse',         count: 3, color: 'var(--yellow)' },
  { key: 'ok', label: 'Normal Traffic',      count: 5, color: 'var(--green)' },
];

export default function IngestDemo({ onIngested }) {
  const [loading,  setLoading]  = useState(false);
  const [result,   setResult]   = useState(null);
  const [error,    setError]    = useState(null);
  const [expanded, setExpanded] = useState(false);

  const runDemo = async () => {
    setLoading(true); setResult(null); setError(null);
    try {
      const records    = buildDemoRecords();
      const { data }   = await api.ingest(records);
      setResult(data);
      setExpanded(true);
      onIngested && onIngested();
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const clearDemo = async () => {
    setResult(null); setExpanded(false);
    onIngested && onIngested();
  };

  return (
    <div style={{
      background:'var(--bg-2)', border:'1px solid var(--border)',
      borderRadius:6, padding:'14px 18px',
    }}>
      {/* Top row */}
      <div style={{ display:'flex', alignItems:'center', gap:16, flexWrap:'wrap' }}>
        <div style={{ flex:1, minWidth:200 }}>
          <div style={{
            fontFamily:'var(--font-cond)', fontSize:'10px', fontWeight:600,
            letterSpacing:'0.12em', textTransform:'uppercase', color:'var(--text-dim)',
            marginBottom:4,
          }}>Full Attack Demo</div>
          <div style={{ fontSize:'12px', color:'var(--text-sec)' }}>
            35 log records — all 6 attack types + normal traffic
          </div>
        </div>

        {/* Attack type pills */}
        <div style={{ display:'flex', gap:6, flexWrap:'wrap' }}>
          {ATTACK_GROUPS.map(g => (
            <span key={g.key} style={{
              fontFamily:'var(--font-mono)', fontSize:'10px',
              padding:'2px 7px', borderRadius:3,
              background:`${g.color}15`,
              border:`1px solid ${g.color}44`,
              color: g.color,
            }}>
              {g.label} ×{g.count}
            </span>
          ))}
        </div>

        <button onClick={runDemo} disabled={loading} style={{
          background: loading ? 'var(--bg-3)' : 'var(--cyan)',
          color:      loading ? 'var(--text-dim)' : 'var(--bg-0)',
          border:'none', borderRadius:4, padding:'8px 20px',
          fontFamily:'var(--font-mono)', fontSize:'12px', fontWeight:600,
          cursor: loading ? 'not-allowed' : 'pointer',
          letterSpacing:'0.05em', transition:'all 0.2s', whiteSpace:'nowrap',
          boxShadow: loading ? 'none' : '0 0 12px var(--cyan-dim)',
          flexShrink:0,
        }}>
          {loading ? 'INGESTING...' : '⚡ RUN FULL DEMO'}
        </button>
      </div>

      {/* Results breakdown */}
      {result && expanded && (
        <div style={{ marginTop:14, paddingTop:14, borderTop:'1px solid var(--border)' }}>
          {/* Summary */}
          <div style={{
            display:'flex', gap:20, marginBottom:12, flexWrap:'wrap',
          }}>
            <span style={{ fontFamily:'var(--font-mono)', fontSize:'12px', color:'var(--green)' }}>
              ✓ {result.processed} processed
            </span>
            <span style={{ fontFamily:'var(--font-mono)', fontSize:'12px', color:'var(--red)' }}>
              ⚑ {result.flagged} flagged
            </span>
            <span style={{ fontFamily:'var(--font-mono)', fontSize:'12px', color:'var(--text-dim)' }}>
              ✓ {result.processed - result.flagged} normal
            </span>
          </div>

          {/* Per-record score grid */}
          <div style={{
            display:'grid',
            gridTemplateColumns:'repeat(auto-fill, minmax(280px, 1fr))',
            gap:6,
          }}>
            {result.results.map((r, i) => {
              const color =
                r.threat_score >= 0.8 ? 'var(--red)'
              : r.threat_score >= 0.6 ? 'var(--orange)'
              : r.threat_score >= 0.4 ? 'var(--yellow)'
              : r.threat_score >= 0.2 ? 'var(--green)'
              : 'var(--text-dim)';
              const pct = Math.round(r.threat_score * 100);
              return (
                <div key={i} style={{
                  display:'flex', alignItems:'center', gap:8,
                  padding:'6px 10px', borderRadius:4,
                  background:'var(--bg-3)',
                  border:`1px solid ${r.is_flagged ? color+'44' : 'var(--border)'}`,
                }}>
                  <span className={`badge badge-${r.threat_level}`} style={{ minWidth:72 }}>
                    {r.threat_level}
                  </span>
                  <div style={{ flex:1, height:4, background:'var(--bg-1)', borderRadius:2 }}>
                    <div style={{
                      width:`${pct}%`, height:'100%',
                      background:color, borderRadius:2,
                      boxShadow: pct >= 60 ? `0 0 4px ${color}` : 'none',
                    }}/>
                  </div>
                  <span style={{
                    fontFamily:'var(--font-mono)', fontSize:'11px',
                    color, minWidth:28, textAlign:'right',
                  }}>{pct}</span>
                  <span style={{
                    fontFamily:'var(--font-mono)', fontSize:'10px',
                    color:'var(--text-dim)', minWidth:18, textAlign:'right',
                  }}>#{i+1}</span>
                </div>
              );
            })}
          </div>

          <div style={{ marginTop:10, display:'flex', justifyContent:'flex-end' }}>
            <button onClick={clearDemo} style={{
              background:'transparent', border:'1px solid var(--border)',
              color:'var(--text-dim)', borderRadius:4, padding:'4px 12px',
              fontFamily:'var(--font-mono)', fontSize:'10px', cursor:'pointer',
            }}>
              DISMISS
            </button>
          </div>
        </div>
      )}

      {error && (
        <div style={{ marginTop:10, fontFamily:'var(--font-mono)', fontSize:'11px', color:'var(--red)' }}>
          ✗ {error} — make sure backend is running on port 8000
        </div>
      )}
    </div>
  );
}