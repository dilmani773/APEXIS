import React, { useState, useRef } from 'react';
import axios from 'axios';
import { BASE } from '../api/client';

function Row({ label, value, mono, color }) {
  return (
    <div style={{
      display:'flex', justifyContent:'space-between', alignItems:'flex-start',
      padding:'8px 0', borderBottom:'1px solid var(--border)', gap:16,
    }}>
      <span style={{
        fontFamily:'var(--font-cond)', fontSize:'10px', fontWeight:600,
        letterSpacing:'0.1em', textTransform:'uppercase',
        color:'var(--text-dim)', whiteSpace:'nowrap', flexShrink:0,
      }}>{label}</span>
      <span style={{
        fontFamily: mono ? 'var(--font-mono)' : 'var(--font-body)',
        fontSize: mono ? '12px' : '13px',
        color: color || 'var(--text-pri)',
        textAlign:'right', wordBreak:'break-all',
      }}>{value}</span>
    </div>
  );
}

function GaugeArc({ score, color, label }) {
  const r    = 36;
  const cx   = 50, cy = 50;
  const circ = Math.PI * r;
  const pct  = Math.max(0, Math.min(1, score));
  const dash = pct * circ;
  return (
    <div style={{ display:'flex', flexDirection:'column', alignItems:'center', gap:4 }}>
      <svg width="100" height="60" viewBox="0 0 100 60">
        <path d={`M ${cx-r} ${cy} A ${r} ${r} 0 0 1 ${cx+r} ${cy}`}
          fill="none" stroke="var(--bg-3)" strokeWidth="6" />
        <path d={`M ${cx-r} ${cy} A ${r} ${r} 0 0 1 ${cx+r} ${cy}`}
          fill="none" stroke={color} strokeWidth="6"
          strokeDasharray={`${dash} ${circ}`} strokeLinecap="round"
          style={{ filter:`drop-shadow(0 0 4px ${color})` }} />
        <text x="50" y="48" textAnchor="middle"
          fontFamily="var(--font-mono)" fontSize="14" fill={color}>
          {Math.round(pct * 100)}
        </text>
      </svg>
      <span style={{ fontFamily:'var(--font-cond)', fontSize:'10px',
        letterSpacing:'0.08em', textTransform:'uppercase', color:'white' }}>
        {label}
      </span>
    </div>
  );
}

export default function IncidentPanel({ alert, onClose }) {
  const [report,  setReport]  = useState(null);
  const [loading, setLoading] = useState(false);
  const [error,   setError]   = useState(null);

  const panelRef  = useRef(null);   // outer scroll container
  const reportRef = useRef(null);   // the report/button block itself

  // Reset report when alert changes, AND scroll panel back to top so the
  // new alert's header, gauges, and report button are immediately visible.
  React.useEffect(() => {
    setReport(alert?.llm_report || null);
    setError(null);
    if (panelRef.current) {
      panelRef.current.scrollTop = 0;
    }
  }, [alert?.id]);

  if (!alert) {
    return (
      <div style={{ display:'flex', flexDirection:'column', alignItems:'center',
        justifyContent:'center', height:'100%', gap:12, color:'white' }}>
        <div style={{ fontSize:'28px', opacity:0.8 }}>⚡</div>
        <div style={{ fontFamily:'var(--font-mono)', fontSize:'12px' }}>SELECT AN ALERT</div>
      </div>
    );
  }

  const scoreColor =
    alert.threat_score >= 0.8 ? 'var(--red)'
  : alert.threat_score >= 0.6 ? 'var(--orange)'
  : alert.threat_score >= 0.4 ? 'var(--yellow)'
  : 'var(--green)';

  const handleGenerateReport = async () => {
    setLoading(true); setError(null);
    try {
      const { data } = await axios.post(
        `${BASE}/incidents/${alert.id}/report`
      );
      setReport(data.report);
      // Once the report lands, bring it into view automatically instead of
      // making the user hunt for it.
      setTimeout(() => {
        reportRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }, 50);
    } catch (e) {
      setError(e.response?.data?.detail || e.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div ref={panelRef} style={{ height:'100%', overflowY:'auto', display:'flex', flexDirection:'column' }}>

      {/* Header */}
      <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between', marginBottom:16 }}>
        <div>
          <div style={{ fontFamily:'var(--font-cond)', fontSize:'11px', fontWeight:600,
            letterSpacing:'0.12em', textTransform:'uppercase', color:'var(--text-sec)' }}>
            Incident Detail
          </div>
          <div style={{ fontFamily:'var(--font-mono)', fontSize:'10px', color:'var(--text-dim)', marginTop:2 }}>
            #{alert.id}
          </div>
        </div>
        <div style={{ display:'flex', alignItems:'center', gap:12 }}>
          <span className={`badge badge-${alert.threat_level}`}>{alert.threat_level}</span>
          <button onClick={onClose} style={{
            background:'none', border:'1px solid var(--border)',
            color:'var(--text-dim)', cursor:'pointer',
            width:28, height:28, borderRadius:4, fontSize:16,
            display:'flex', alignItems:'center', justifyContent:'center',
          }}>×</button>
        </div>
      </div>

      {/* Score gauges */}
      <div style={{
        display:'flex', justifyContent:'space-around',
        padding:'16px 0', borderTop:'1px solid var(--border)',
        borderBottom:'1px solid var(--border)', marginBottom:16,
      }}>
        <GaugeArc score={alert.threat_score} color={scoreColor}   label="Ensemble" />
        <GaugeArc score={alert.if_score}     color="var(--cyan)"  label="Isolation F." />
        <GaugeArc score={alert.ae_score}     color="var(--green)" label="Autoencoder" />
      </div>

      {/* LLM Report section — MOVED here, right after the gauges, so the
          button (or the generated report) is visible immediately without
          scrolling past the field details below. */}
      <div ref={reportRef} style={{ marginBottom:16 }}>
        {report ? (
          <div style={{
            padding:14, background:'var(--bg-2)', borderRadius:6,
            border:'1px solid var(--border)',
          }}>
            <div style={{
              fontFamily:'var(--font-cond)', fontSize:'10px', fontWeight:600,
              letterSpacing:'0.1em', textTransform:'uppercase',
              color:'var(--cyan)', marginBottom:8,
            }}>⚡ AI Forensic Report</div>
            <div style={{
              fontFamily:'var(--font-body)', fontSize:'12px',
              color:'var(--text-sec)', lineHeight:1.7,
              maxHeight:'none',
            }}>{report}</div>
          </div>
        ) : (
          <button
            onClick={handleGenerateReport}
            disabled={loading}
            style={{
              width:'100%', padding:'10px',
              background: loading ? 'var(--bg-3)' : 'transparent',
              border:`1px solid ${loading ? 'var(--border)' : 'var(--cyan)'}`,
              color: loading ? 'var(--text-dim)' : 'var(--cyan)',
              borderRadius:5, cursor: loading ? 'not-allowed' : 'pointer',
              fontFamily:'var(--font-mono)', fontSize:'12px',
              letterSpacing:'0.05em', transition:'all 0.2s',
              boxShadow: loading ? 'none' : '0 0 12px var(--cyan-dim)',
            }}
          >
            {loading ? 'GENERATING REPORT...' : '⚡ GENERATE AI FORENSIC REPORT'}
          </button>
        )}
        {error && (
          <div style={{
            marginTop:8, fontFamily:'var(--font-mono)', fontSize:'11px',
            color:'var(--red)',
          }}>✗ {error}</div>
        )}
      </div>

      {/* Field rows — now below the report/button, and scrolls on its own
          if it runs long, without pushing the button out of view. */}
      <div style={{ flex:1, minHeight:0, overflowY:'auto' }}>
        <Row label="Timestamp"  value={alert.timestamp.slice(0,19).replace('T',' ')} mono />
        <Row label="IP Address" value={alert.ip_address}  mono color="var(--cyan)" />
        <Row label="User ID"    value={alert.user_id}     mono />
        <Row label="Endpoint"   value={alert.endpoint}    mono />
        <Row label="Method"     value={alert.method}      mono />
        <Row label="Status"     value={alert.status_code} mono
          color={alert.status_code >= 400 ? 'var(--red)' : 'var(--green)'} />
        <Row label="Country"    value={alert.country_code} mono
          color={alert.country_code === 'XX' ? 'var(--red)' : 'var(--text-pri)'} />
        <Row label="User Agent" value={alert.user_agent.slice(0,38)+'...'} />
      </div>
    </div>
  );
}