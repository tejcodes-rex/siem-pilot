import React, { useState, useEffect } from 'react';
import './App.css';
import Login from './components/Login';
import ChatInterface from './components/ChatInterface';
import Dashboard from './components/Dashboard';
import AlertsList from './components/AlertsList';
import InvestigationsList from './components/InvestigationsList';
import Logo from './components/Logo';

function App() {
  const [currentView, setCurrentView] = useState('dashboard');
  const [token, setToken] = useState(null);
  const [loading, setLoading] = useState(true);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mode, setMode] = useState('demo'); // 'real' or 'demo'

  useEffect(() => {
    const savedToken = localStorage.getItem('token');
    const savedMode = localStorage.getItem('mode') || 'demo';
    if (savedToken) {
      setToken(savedToken);
    }
    setMode(savedMode);
    setLoading(false);
  }, []);

  const handleModeToggle = () => {
    const newMode = mode === 'demo' ? 'real' : 'demo';
    setMode(newMode);
    localStorage.setItem('mode', newMode);
  };

  const handleLogin = (newToken) => {
    setToken(newToken);
  };

  const handleLogout = () => {
    localStorage.removeItem('token');
    setToken(null);
    setCurrentView('dashboard');
  };

  if (loading) {
    return (
      <div className="loading-container">
        <div className="loading-spinner"></div>
        <p>Loading SIEM-Pilot...</p>
      </div>
    );
  }

  if (!token) {
    return <Login onLogin={handleLogin} />;
  }

  return (
    <div className="app-container">
      <aside className={"sidebar " + (sidebarCollapsed ? 'collapsed' : '')}>
        <div className="sidebar-header">
          <Logo size="small" showText={!sidebarCollapsed} />
          <button
            className="collapse-btn"
            onClick={() => setSidebarCollapsed(!sidebarCollapsed)}
          >
            ☰
          </button>
        </div>

        <nav className="sidebar-nav">
          <button
            className={"nav-item " + (currentView === 'dashboard' ? 'active' : '')}
            onClick={() => setCurrentView('dashboard')}
          >
            <span className="nav-icon">■</span>
            {!sidebarCollapsed && <span>Dashboard</span>}
          </button>

          <button
            className={"nav-item " + (currentView === 'alerts' ? 'active' : '')}
            onClick={() => setCurrentView('alerts')}
          >
            <span className="nav-icon">▲</span>
            {!sidebarCollapsed && <span>Alerts</span>}
          </button>

          <button
            className={"nav-item " + (currentView === 'investigations' ? 'active' : '')}
            onClick={() => setCurrentView('investigations')}
          >
            <span className="nav-icon">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <circle cx="11" cy="11" r="8"></circle>
                <path d="m21 21-4.35-4.35"></path>
              </svg>
            </span>
            {!sidebarCollapsed && <span>Investigations</span>}
          </button>

          <button
            className={"nav-item " + (currentView === 'chat' ? 'active' : '')}
            onClick={() => setCurrentView('chat')}
          >
            <span className="nav-icon">◆</span>
            {!sidebarCollapsed && <span>AI Assistant</span>}
          </button>
        </nav>

        <div className="sidebar-footer">
          {!sidebarCollapsed && (
            <div className="user-info">
              <div className="user-avatar">A</div>
              <div className="user-details">
                <div className="user-name">Admin</div>
                <div className="user-role">Administrator</div>
              </div>
            </div>
          )}
          <button className="logout-btn" onClick={handleLogout} title="Logout">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"></path>
              <polyline points="16 17 21 12 16 7"></polyline>
              <line x1="21" y1="12" x2="9" y2="12"></line>
            </svg>
            {!sidebarCollapsed && <span>Logout</span>}
          </button>
        </div>
      </aside>

      <main className="main-content">
        <header className="top-bar">
          <h1 className="page-title">
            {currentView === 'dashboard' && 'Security Dashboard'}
            {currentView === 'alerts' && 'Security Alerts'}
            {currentView === 'investigations' && 'Security Investigations'}
            {currentView === 'chat' && 'AI Security Assistant'}
          </h1>
          <div className="top-bar-actions">
            <div className="mode-toggle-container">
              <span className={`mode-label ${mode === 'demo' ? 'active' : ''}`}>Demo Mode</span>
              <label className="mode-toggle-switch">
                <input
                  type="checkbox"
                  checked={mode === 'real'}
                  onChange={handleModeToggle}
                />
                <span className="toggle-slider"></span>
              </label>
              <span className={`mode-label ${mode === 'real' ? 'active' : ''}`}>Real Mode</span>
            </div>
            <div className="status-indicator">
              <span className="status-dot online"></span>
              <span className="status-text">Systems Operational</span>
            </div>
          </div>
        </header>

        <div className="content-area">
          {currentView === 'dashboard' && <Dashboard token={token} mode={mode} />}
          {currentView === 'alerts' && <AlertsList token={token} mode={mode} />}
          {currentView === 'investigations' && <InvestigationsList token={token} mode={mode} />}
          {currentView === 'chat' && <ChatInterface token={token} mode={mode} />}
        </div>
      </main>
    </div>
  );
}

export default App;
