import React from 'react';

function StatCard({ label, value, sub, color, glow }) {
  return (
    <div style={{
      background:'var(--bg-1)', border:`1px solid ${color}33`,
      borderRadius:6, padding:'18px 20px',
      boxShadow: glow ? `0 0 20px ${color}15` : 'none',
      flex:1, minWidth:140,
    }}>
      <div style={{
        fontFamily:'var(--font-cond)', fontSize:'10px', fontWeight:600,
        letterSpacing:'0.14em', textTransform:'uppercase',
        color:'var(--text-sec)', marginBottom:8,
      }}>{label}</div>
      <div style={{
        fontFamily:'var(--font-mono)', fontSize:'28px',
        color: color, lineHeight:1,
      }}>{value}</div>
      {sub && (
        <div style={{
          fontFamily:'var(--font-mono)', fontSize:'11px',
          color:'var(--text-dim)', marginTop:6,
        }}>{sub}</div>
      )}
    </div>
  );
}

export default function StatCards({ stats }) {
  if (!stats) return null;
  const { total_flagged, by_threat_level, recent_24h, flag_rate } = stats;

  const critical = by_threat_level?.CRITICAL || 0;
  const high     = by_threat_level?.HIGH     || 0;
  const medium   = by_threat_level?.MEDIUM   || 0;

  return (
    <div style={{ display:'flex', gap:12, flexWrap:'wrap' }}>
      <StatCard
        label="Total Flagged"
        value={total_flagged.toLocaleString()}
        sub={`${(flag_rate * 100).toFixed(1)}% flag rate`}
        color="var(--cyan)"
        glow
      />
      <StatCard
        label="Critical"
        value={critical.toLocaleString()}
        sub="Immediate action"
        color="var(--red)"
        glow={critical > 0}
      />
      <StatCard
        label="High"
        value={high.toLocaleString()}
        sub="Investigate now"
        color="var(--orange)"
      />
      <StatCard
        label="Medium"
        value={medium.toLocaleString()}
        sub="Monitor closely"
        color="var(--yellow)"
      />
      <StatCard
        label="Last 24h"
        value={recent_24h.toLocaleString()}
        sub="New alerts"
        color="var(--green)"
      />
    </div>
  );
}