import React from 'react';
import {
  BarChart, Bar, XAxis, YAxis, Tooltip,
  ResponsiveContainer, Cell, PieChart, Pie, Legend,
} from 'recharts';

const LEVEL_COLORS = {
  CRITICAL: '#ff3b5c',
  HIGH:     '#ff8c42',
  MEDIUM:   '#ffd23f',
  LOW:      '#00ff88',
  NORMAL:   '#3d5570',
};

const CustomTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null;
  return (
    <div style={{
      background:'var(--bg-2)', border:'1px solid var(--border)',
      padding:'8px 12px', borderRadius:4,
      fontFamily:'var(--font-mono)', fontSize:'12px',
    }}>
      <div style={{ color:'var(--text-sec)', marginBottom:4 }}>{label}</div>
      {payload.map((p, i) => (
        <div key={i} style={{ color: p.color || 'var(--cyan)' }}>
          {p.value.toLocaleString()}
        </div>
      ))}
    </div>
  );
};

export function ThreatLevelChart({ byLevel }) {
  const data = Object.entries(byLevel || {}).map(([level, count]) => ({
    level, count,
  })).sort((a, b) => {
    const order = ['CRITICAL','HIGH','MEDIUM','LOW','NORMAL'];
    return order.indexOf(a.level) - order.indexOf(b.level);
  });

  if (!data.length) return (
    <div style={{ display:'flex', alignItems:'center', justifyContent:'center',
      height:160, fontFamily:'var(--font-mono)', fontSize:'12px', color:'var(--text-dim)' }}>
      NO DATA YET
    </div>
  );

  return (
    <ResponsiveContainer width="100%" height={160}>
      <BarChart data={data} margin={{ top:4, right:8, bottom:4, left:0 }}>
        <XAxis dataKey="level"
          tick={{ fontFamily:'var(--font-mono)', fontSize:10, fill:'var(--text-dim)' }}
          axisLine={false} tickLine={false}
        />
        <YAxis
          tick={{ fontFamily:'var(--font-mono)', fontSize:10, fill:'var(--text-dim)' }}
          axisLine={false} tickLine={false} width={32}
        />
        <Tooltip content={<CustomTooltip />} cursor={false} />
        <Bar dataKey="count" radius={[3,3,0,0]}>
          {data.map((d, i) => (
            <Cell key={i} fill={LEVEL_COLORS[d.level] || '#3d5570'} />
          ))}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  );
}

export function TopIPsChart({ topIPs }) {
  if (!topIPs?.length) return (
    <div style={{ display:'flex', alignItems:'center', justifyContent:'center',
      height:160, fontFamily:'var(--font-mono)', fontSize:'12px', color:'var(--text-dim)' }}>
      NO DATA YET
    </div>
  );

  return (
    <div style={{ display:'flex', flexDirection:'column', gap:8 }}>
      {topIPs.map((item, i) => {
        const max = topIPs[0].count;
        const pct = (item.count / max) * 100;
        return (
          <div key={i} style={{ display:'flex', alignItems:'center', gap:10 }}>
            <span style={{
              fontFamily:'var(--font-mono)', fontSize:'12px',
              color:'var(--cyan)', minWidth:130, flexShrink:0,
            }}>{item.ip}</span>
            <div style={{ flex:1, height:6, background:'var(--bg-3)', borderRadius:3 }}>
              <div style={{
                width:`${pct}%`, height:'100%',
                background:'var(--cyan)', borderRadius:3,
                boxShadow:'0 0 6px var(--cyan)',
                transition:'width 0.5s ease',
              }}/>
            </div>
            <span style={{
              fontFamily:'var(--font-mono)', fontSize:'11px',
              color:'var(--text-sec)', minWidth:30, textAlign:'right',
            }}>{item.count}</span>
          </div>
        );
      })}
    </div>
  );
}

export function TopEndpointsChart({ topEndpoints }) {
  if (!topEndpoints?.length) return (
    <div style={{ display:'flex', alignItems:'center', justifyContent:'center',
      height:120, fontFamily:'var(--font-mono)', fontSize:'12px', color:'var(--text-dim)' }}>
      NO DATA YET
    </div>
  );

  return (
    <div style={{ display:'flex', flexDirection:'column', gap:8 }}>
      {topEndpoints.map((item, i) => {
        const max = topEndpoints[0].count;
        const pct = (item.count / max) * 100;
        return (
          <div key={i} style={{ display:'flex', alignItems:'center', gap:10 }}>
            <span style={{
              fontFamily:'var(--font-mono)', fontSize:'11px',
              color:'var(--yellow)', minWidth:160, flexShrink:0,
              overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap',
            }}>{item.endpoint}</span>
            <div style={{ flex:1, height:5, background:'var(--bg-3)', borderRadius:3 }}>
              <div style={{
                width:`${pct}%`, height:'100%',
                background:'var(--yellow)', borderRadius:3,
                transition:'width 0.5s ease',
              }}/>
            </div>
            <span style={{
              fontFamily:'var(--font-mono)', fontSize:'11px',
              color:'var(--text-sec)', minWidth:30, textAlign:'right',
            }}>{item.count}</span>
          </div>
        );
      })}
    </div>
  );
}