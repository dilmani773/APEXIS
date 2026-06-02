import React from 'react';

export default function Header({ modelLoaded, liveCount }) {
  return (
    <header style={{
      display:'flex', alignItems:'center', justifyContent:'space-between',
      padding:'0 28px', height:'56px',
      background:'var(--bg-1)', borderBottom:'1px solid var(--border)',
      position:'sticky', top:0, zIndex:100,
    }}>
      <div style={{display:'flex',alignItems:'center',gap:16}}>
        <div style={{
          fontFamily:'var(--font-mono)', fontSize:'18px',
          color:'var(--cyan)', letterSpacing:'0.15em',
        }}>
          APEXIS
        </div>
        <div style={{
          fontFamily:'var(--font-cond)', fontSize:'11px',
          color:'var(--text-dim)', letterSpacing:'0.1em', textTransform:'uppercase',
          paddingTop:2,
        }}>
          API Threat Intelligence
        </div>
      </div>

      <div style={{display:'flex',alignItems:'center',gap:24}}>
        {/* Live indicator */}
        <div style={{display:'flex',alignItems:'center',gap:8}}>
          <div style={{
            width:7, height:7, borderRadius:'50%',
            background: liveCount > 0 ? 'var(--red)' : 'var(--green)',
            boxShadow: liveCount > 0
              ? '0 0 8px var(--red)'
              : '0 0 8px var(--green)',
          }}/>
          <span style={{
            fontFamily:'var(--font-mono)', fontSize:'11px',
            color: liveCount > 0 ? 'var(--red)' : 'var(--green)',
          }}>
            {liveCount > 0 ? `${liveCount} LIVE ALERTS` : 'MONITORING'}
          </span>
        </div>

        {/* Model status */}
        <div style={{
          display:'flex', alignItems:'center', gap:6,
          fontFamily:'var(--font-mono)', fontSize:'11px',
          color: modelLoaded ? 'var(--cyan)' : 'var(--text-dim)',
        }}>
          <div style={{
            width:6, height:6, borderRadius:'50%',
            background: modelLoaded ? 'var(--cyan)' : 'var(--text-dim)',
          }}/>
          MODEL {modelLoaded ? 'LOADED' : 'OFFLINE'}
        </div>

        {/* Clock */}
        <Clock />
      </div>
    </header>
  );
}

function Clock() {
  const [t, setT] = React.useState(new Date());
  React.useEffect(() => {
    const id = setInterval(() => setT(new Date()), 1000);
    return () => clearInterval(id);
  }, []);
  return (
    <span style={{fontFamily:'var(--font-mono)',fontSize:'12px',color:'var(--text-dim)'}}>
      {t.toUTCString().slice(17,25)} UTC
    </span>
  );
}