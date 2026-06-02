import React, { useState, useEffect, useCallback } from 'react';
import './styles/globals.css';
import { api } from './api/client';
import { useAlertStream } from './hooks/useAlerts';
import Header        from './components/Header';
import StatCards     from './components/StatCards';
import ThreatFeed    from './components/ThreatFeed';
import IncidentPanel from './components/IncidentPanel';
import IngestDemo    from './components/IngestDemo';
import { ThreatLevelChart, TopIPsChart, TopEndpointsChart } from './components/Charts';

export default function App() {
  const [stats,        setStats]        = useState(null);
  const [alerts,       setAlerts]       = useState([]);
  const [selected,     setSelected]     = useState(null);
  const [modelLoaded,  setModelLoaded]  = useState(false);
  const [liveCount,    setLiveCount]    = useState(0);
  const [filter,       setFilter]       = useState('ALL');
  const [loading,      setLoading]      = useState(true);

  const fetchAll = useCallback(async () => {
    try {
      const [healthRes, statsRes, alertsRes] = await Promise.all([
        api.health(),
        api.stats(),
        api.alerts({ limit: 100 }),
      ]);
      setModelLoaded(healthRes.data.model_loaded);
      setStats(statsRes.data);
      setAlerts(alertsRes.data.alerts);
    } catch (e) {
      console.error('Fetch error:', e.message);
    } finally {
      setLoading(false);
    }
  }, []);

  // Initial load + polling every 15s
  useEffect(() => {
    fetchAll();
    const id = setInterval(fetchAll, 15000);
    return () => clearInterval(id);
  }, [fetchAll]);

  // WebSocket live stream
  const handleLiveAlert = useCallback((alert) => {
    setAlerts(prev => [alert, ...prev].slice(0, 100));
    setLiveCount(c => c + 1);
    setTimeout(() => setLiveCount(c => Math.max(0, c - 1)), 5000);
    fetchAll(); // refresh stats
  }, [fetchAll]);

  useAlertStream(handleLiveAlert);

  // Filter alerts
  const filtered = filter === 'ALL'
    ? alerts
    : alerts.filter(a => a.threat_level === filter);

  const FILTERS = ['ALL','CRITICAL','HIGH','MEDIUM','LOW'];
  const filterColors = {
    ALL:'var(--cyan)', CRITICAL:'var(--red)', HIGH:'var(--orange)',
    MEDIUM:'var(--yellow)', LOW:'var(--green)',
  };

  return (
    <div style={{ display:'flex', flexDirection:'column', minHeight:'100vh' }}>
      <Header modelLoaded={modelLoaded} liveCount={liveCount} />

      <main style={{ flex:1, padding:'20px 24px', display:'flex', flexDirection:'column', gap:16 }}>

        {/* Stat cards */}
        <StatCards stats={stats} />

        {/* Demo ingest bar */}
        <IngestDemo onIngested={fetchAll} />

        {/* Main content: feed + incident panel */}
        <div style={{ display:'flex', gap:16, flex:1 }}>

          {/* Left: charts + feed */}
          <div style={{ flex:1, display:'flex', flexDirection:'column', gap:16, minWidth:0 }}>

            {/* Charts row */}
            <div style={{ display:'flex', gap:16 }}>
              <div className="card" style={{ flex:1 }}>
                <div className="card-header">
                  <span className="card-title">Alerts by Threat Level</span>
                </div>
                <ThreatLevelChart byLevel={stats?.by_threat_level} />
              </div>
              <div className="card" style={{ flex:1 }}>
                <div className="card-header">
                  <span className="card-title">Top Flagged IPs</span>
                </div>
                <TopIPsChart topIPs={stats?.top_flagged_ips} />
              </div>
              <div className="card" style={{ flex:1 }}>
                <div className="card-header">
                  <span className="card-title">Top Flagged Endpoints</span>
                </div>
                <TopEndpointsChart topEndpoints={stats?.top_flagged_eps} />
              </div>
            </div>

            {/* Alert feed */}
            <div className="card scan-line" style={{ flex:1 }}>
              <div className="card-header">
                <span className="card-title">
                  Threat Feed
                  {loading && (
                    <span style={{ marginLeft:8, color:'white', fontWeight:600 }}>
                      loading...
                    </span>
                  )}
                </span>
                {/* Filter tabs */}
                <div style={{ display:'flex', gap:6 }}>
                  {FILTERS.map(f => (
                    <button key={f} onClick={() => setFilter(f)} style={{
                      background: filter === f ? `${filterColors[f]}22` : 'transparent',
                      border: `1px solid ${filter === f ? filterColors[f] : 'var(--border)'}`,
                      color: filter === f ? filterColors[f] : 'white',
                      borderRadius:3, padding:'3px 10px',
                      fontFamily:'var(--font-mono)', fontSize:'10px',
                      cursor:'pointer', letterSpacing:'0.05em',
                      transition:'all 0.15s',
                    }}>{f}</button>
                  ))}
                </div>
              </div>
              <ThreatFeed
                alerts={filtered}
                onSelect={setSelected}
                selectedId={selected?.id}
              />
            </div>
          </div>

          {/* Right: incident detail panel */}
          <div className="card" style={{ width:340, flexShrink:0 }}>
            <IncidentPanel alert={selected} onClose={() => setSelected(null)} />
          </div>
        </div>
      </main>
    </div>
  );
}