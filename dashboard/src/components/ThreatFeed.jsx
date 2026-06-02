import React from 'react';

function levelColor(l) {
  return { CRITICAL:'var(--red)', HIGH:'var(--orange)',
           MEDIUM:'var(--yellow)', LOW:'var(--green)',
           NORMAL:'var(--text-sec)' }[l] || 'var(--text-sec)';
}

function ScoreBar({ score }) {
  const pct   = Math.round(score * 100);
  const color = score >= 0.8 ? 'var(--red)'
              : score >= 0.6 ? 'var(--orange)'
              : score >= 0.4 ? 'var(--yellow)'
              : score >= 0.2 ? 'var(--green)'
              : 'var(--text-dim)';
  return (
    <div style={{ display:'flex', alignItems:'center', gap:8, minWidth:100 }}>
      <div style={{
        flex:1, height:4, background:'var(--bg-3)', borderRadius:2,
      }}>
        <div style={{
          width:`${pct}%`, height:'100%',
          background:color, borderRadius:2,
          transition:'width 0.3s ease',
          boxShadow: score >= 0.6 ? `0 0 6px ${color}` : 'none',
        }}/>
      </div>
      <span style={{
        fontFamily:'var(--font-mono)', fontSize:'11px',
        color, minWidth:30, textAlign:'right',
      }}>{pct}</span>
    </div>
  );
}

export default function ThreatFeed({ alerts, onSelect, selectedId }) {
  if (!alerts?.length) {
    return (
      <div style={{
        display:'flex', flexDirection:'column',
        alignItems:'center', justifyContent:'center',
        height:200, gap:12, color:'var(--text-dim)',
      }}>
        <div style={{ fontFamily:'var(--font-mono)', fontSize:'13px' }}>
          NO ALERTS IN DATABASE
        </div>
        <div style={{ fontSize:'12px' }}>
          Run the ingest demo to populate alerts
        </div>
      </div>
    );
  }

  return (
    <div style={{ overflowX:'auto' }}>
      <table style={{ width:'100%', borderCollapse:'collapse' }}>
        <thead>
          <tr style={{ borderBottom:'1px solid var(--border)' }}>
            {['Time','IP Address','Endpoint','Method','Status','Score','Level'].map(h => (
              <th key={h} style={{
                padding:'8px 12px', textAlign:'left',
                fontFamily:'var(--font-cond)', fontSize:'10px',
                fontWeight:600, letterSpacing:'0.1em',
                textTransform:'uppercase', color:'var(--text-dim)',
              }}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {alerts.map(a => {
            const isSelected = a.id === selectedId;
            const color      = levelColor(a.threat_level);
            return (
              <tr
                key={a.id}
                onClick={() => onSelect(a)}
                style={{
                  borderBottom:'1px solid var(--border)',
                  background: isSelected ? 'var(--bg-3)' : 'transparent',
                  cursor:'pointer',
                  transition:'background 0.15s',
                }}
                onMouseEnter={e => !isSelected && (e.currentTarget.style.background='var(--bg-2)')}
                onMouseLeave={e => !isSelected && (e.currentTarget.style.background='transparent')}
              >
                <td style={{padding:'10px 12px', fontFamily:'var(--font-mono)', fontSize:'11px', color:'var(--text-sec)', whiteSpace:'nowrap'}}>
                  {a.timestamp.slice(0,19).replace('T',' ')}
                </td>
                <td style={{padding:'10px 12px', fontFamily:'var(--font-mono)', fontSize:'12px', color:'var(--cyan)'}}>
                  {a.ip_address}
                </td>
                <td style={{padding:'10px 12px', fontFamily:'var(--font-mono)', fontSize:'11px', color:'var(--text-pri)', maxWidth:180, overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap'}}>
                  {a.endpoint}
                </td>
                <td style={{padding:'10px 12px'}}>
                  <span style={{
                    fontFamily:'var(--font-mono)', fontSize:'10px',
                    padding:'2px 6px', borderRadius:3,
                    background:'var(--bg-3)', color:'var(--text-sec)',
                  }}>{a.method}</span>
                </td>
                <td style={{padding:'10px 12px', fontFamily:'var(--font-mono)', fontSize:'12px', color: a.status_code >= 400 ? 'var(--red)' : 'var(--green)'}}>
                  {a.status_code}
                </td>
                <td style={{padding:'10px 12px', minWidth:130}}>
                  <ScoreBar score={a.threat_score} />
                </td>
                <td style={{padding:'10px 12px'}}>
                  <span className={`badge badge-${a.threat_level}`}>
                    {a.threat_level}
                  </span>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}