import React, { useState, useEffect } from 'react';
import './AlertsList.css';

function AlertsList({ token, mode }) {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    fetchAlerts();
  }, [token, mode]);

  const fetchAlerts = async () => {
    try {
      setLoading(true);
      setError(null);

      const response = await fetch(`/api/v1/alerts/?mode=${mode}`, {
        headers: {
          'Authorization': 'Bearer ' + token
        }
      });

      if (!response.ok) {
        throw new Error('Failed to fetch alerts');
      }

      const data = await response.json();
      setAlerts(data.alerts || []);
    } catch (err) {
      setError(err.message);
      console.error('Error fetching alerts:', err);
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
    const diff = Math.floor((now - date) / 1000 / 60);
    
    if (diff < 1) return 'Just now';
    if (diff < 60) return diff + ' min ago';
    const hours = Math.floor(diff / 60);
    if (diff < 1440) return hours + ' hour' + (hours > 1 ? 's' : '') + ' ago';
    const days = Math.floor(diff / 1440);
    return days + ' day' + (days > 1 ? 's' : '') + ' ago';
  };

  if (loading) {
    return (
      <div className="alerts-container">
        <div className="loading-message">Loading alerts...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="alerts-container">
        <div className="error-message">
          Error: {error}
          <button onClick={fetchAlerts} className="retry-button">Retry</button>
        </div>
      </div>
    );
  }

  return (
    <div className="alerts-container">
      <div className="alerts-header">
        <h2>Security Alerts ({alerts.length})</h2>
        <button onClick={fetchAlerts} className="refresh-button">Refresh</button>
      </div>

      {alerts.length === 0 ? (
        <div className="no-alerts">
          <p>No alerts found</p>
          <p className="subtitle">All systems running normally</p>
        </div>
      ) : (
        <div className="alerts-table">
          <div className="table-header">
            <div>Severity</div>
            <div>Title</div>
            <div>Rule ID</div>
            <div>Time</div>
            <div>Status</div>
            <div>Actions</div>
          </div>

          {alerts.map(alert => (
            <div key={alert.id} className={'table-row ' + getSeverityClass(alert.severity)}>
              <div className="severity-badge">
                {alert.severity?.toUpperCase() || 'UNKNOWN'}
              </div>
              <div className="alert-title-cell">
                {alert.title || 'Untitled Alert'}
                {alert.description && (
                  <div className="alert-description">{alert.description}</div>
                )}
              </div>
              <div className="source-cell">
                {alert.rule_id || 'N/A'}
              </div>
              <div className="time-cell">{getTimeAgo(alert.created_at)}</div>
              <div className="status-cell">
                <span className={'status-badge ' + alert.status}>
                  {alert.status || 'unknown'}
                </span>
              </div>
              <div className="actions-cell">
                <button className="action-button" title="Investigate">
                  Investigate
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default AlertsList;
