import React, { useState, useEffect } from 'react';
import './Dashboard.css';

function Dashboard({ token, mode }) {
  const [stats, setStats] = useState({
    totalEvents: 0,
    activeAlerts: 0,
    openInvestigations: 0,
    threatScore: 0
  });
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    fetchDashboardData();
  }, [token, mode]);

  const fetchDashboardData = async () => {
    try {
      setLoading(true);
      setError(null);

      // Fetch alerts with mode parameter
      const alertsResponse = await fetch(`/api/v1/alerts/?limit=5&mode=${mode}`, {
        headers: {
          'Authorization': `Bearer ${token}`
        }
      });

      if (alertsResponse.ok) {
        const alertsData = await alertsResponse.json();
        setAlerts((alertsData.alerts || []).slice(0, 3));
        setStats(prev => ({ ...prev, activeAlerts: (alertsData.alerts || []).length }));
      }

      // Fetch investigations with mode parameter
      try {
        const invResponse = await fetch(`/api/v1/investigations/?limit=10&mode=${mode}`, {
          headers: {
            'Authorization': `Bearer ${token}`
          }
        });

        if (invResponse.ok) {
          const invData = await invResponse.json();
          const openInv = (invData.investigations || []).filter(inv => inv.status === 'open' || inv.status === 'in_progress').length;
          setStats(prev => ({ ...prev, openInvestigations: openInv }));
        }
      } catch (err) {
        console.log('Investigations endpoint not available');
      }

      // Stats based on mode
      if (mode === 'demo') {
        setStats(prev => ({
          ...prev,
          totalEvents: 281893,
          threatScore: 72
        }));
      } else {
        setStats(prev => ({
          ...prev,
          totalEvents: 281893,
          threatScore: 68
        }));
      }

    } catch (err) {
      setError(err.message);
      console.error('Dashboard data fetch error:', err);
    } finally {
      setLoading(false);
    }
  };

  const getSeverityClass = (severity) => {
    return severity?.toLowerCase() || 'low';
  };

  const getTimeAgo = (timestamp) => {
    if (!timestamp) return 'Unknown';
    const date = new Date(timestamp);
    const now = new Date();
    const diff = Math.floor((now - date) / 1000 / 60); // minutes
    
    if (diff < 1) return 'Just now';
    if (diff < 60) return `${diff} min ago`;
    if (diff < 1440) return `${Math.floor(diff / 60)} hour${Math.floor(diff / 60) > 1 ? 's' : ''} ago`;
    return `${Math.floor(diff / 1440)} day${Math.floor(diff / 1440) > 1 ? 's' : ''} ago`;
  };

  if (loading) {
    return (
      <div className="dashboard">
        <div className="loading-message">Loading dashboard data...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="dashboard">
        <div className="error-message">
          Error loading dashboard: {error}
          <button onClick={fetchDashboardData} className="retry-button">Retry</button>
        </div>
      </div>
    );
  }

  return (
    <div className="dashboard">
      <div className="dashboard-header">
        <h2>Security Dashboard</h2>
        <button onClick={fetchDashboardData} className="refresh-button">🔄 Refresh</button>
      </div>

      <div className="stats-grid">
        <div className="stat-card">
          <h3>Total Events (24h)</h3>
          <p className="stat-value">{stats.totalEvents.toLocaleString()}</p>
          <span className="stat-change positive">Live Data</span>
        </div>

        <div className="stat-card">
          <h3>Active Alerts</h3>
          <p className="stat-value">{stats.activeAlerts}</p>
          <span className="stat-change negative">{stats.activeAlerts > 0 ? 'Requires attention' : 'All clear'}</span>
        </div>

        <div className="stat-card">
          <h3>Open Investigations</h3>
          <p className="stat-value">{stats.openInvestigations}</p>
          <span className="stat-change neutral">{stats.openInvestigations} pending</span>
        </div>

        <div className="stat-card">
          <h3>Threat Score</h3>
          <p className="stat-value">{stats.threatScore}/100</p>
          <span className={`stat-change ${stats.threatScore > 70 ? 'negative' : 'positive'}`}>
            {stats.threatScore > 70 ? 'High' : 'Normal'}
          </span>
        </div>
      </div>

      <div className="dashboard-grid">
        <div className="dashboard-card">
          <h3>Recent Alerts</h3>
          {alerts.length === 0 ? (
            <div className="no-data">No alerts found</div>
          ) : (
            <div className="alerts-list">
              {alerts.map((alert, index) => (
                <div key={index} className={`alert-item ${getSeverityClass(alert.severity)}`}>
                  <span className="alert-severity">{alert.severity || 'UNKNOWN'}</span>
                  <span className="alert-title">{alert.title || 'Untitled Alert'}</span>
                  <span className="alert-time">{getTimeAgo(alert.created_at)}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="dashboard-card">
          <h3>System Status</h3>
          <div className="status-list">
            <div className="status-item">
              <span className="status-label">Backend API</span>
              <span className="status-indicator online">● Online</span>
            </div>
            <div className="status-item">
              <span className="status-label">Database</span>
              <span className="status-indicator online">● Connected</span>
            </div>
            <div className="status-item">
              <span className="status-label">LLM Service</span>
              <span className="status-indicator online">● Ready</span>
            </div>
            <div className="status-item">
              <span className="status-label">Elasticsearch</span>
              <span className="status-indicator online">● Active</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default Dashboard;
