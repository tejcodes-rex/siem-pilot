import React, { useState, useEffect } from 'react';
import './InvestigationsList.css';

function InvestigationsList({ token, mode }) {
  const [investigations, setInvestigations] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [filterStatus, setFilterStatus] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedInvestigation, setSelectedInvestigation] = useState(null);
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [showEditModal, setShowEditModal] = useState(false);
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(null);
  const [newInvestigation, setNewInvestigation] = useState({ title: '', description: '' });
  const [editInvestigation, setEditInvestigation] = useState(null);

  useEffect(() => {
    fetchInvestigations();
  }, [filterStatus, mode]);

  const fetchInvestigations = async () => {
    setLoading(true);
    setError(null);

    try {
      const statusParam = filterStatus === 'all' ? '' : `&status=${filterStatus}`;
      const url = `/api/v1/investigations/?mode=${mode}${statusParam}`;

      const response = await fetch(url, {
        headers: {
          'Authorization': 'Bearer ' + token
        }
      });

      if (!response.ok) {
        throw new Error('Failed to fetch investigations');
      }

      const data = await response.json();
      setInvestigations(data.investigations || []);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const createInvestigation = async () => {
    if (!newInvestigation.title.trim()) {
      alert('Please enter a title');
      return;
    }

    try {
      const response = await fetch('/api/v1/investigations/', {
        method: 'POST',
        headers: {
          'Authorization': 'Bearer ' + token,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(newInvestigation)
      });

      if (!response.ok) {
        throw new Error('Failed to create investigation');
      }

      setShowCreateModal(false);
      setNewInvestigation({ title: '', description: '' });
      fetchInvestigations();
    } catch (err) {
      alert('Error creating investigation: ' + err.message);
    }
  };

  const updateInvestigation = async () => {
    if (!editInvestigation.title.trim()) {
      alert('Please enter a title');
      return;
    }

    try {
      const response = await fetch(`/api/v1/investigations/${editInvestigation.id}`, {
        method: 'PUT',
        headers: {
          'Authorization': 'Bearer ' + token,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          title: editInvestigation.title,
          description: editInvestigation.description,
          status: editInvestigation.status,
          priority: editInvestigation.priority
        })
      });

      if (!response.ok) {
        throw new Error('Failed to update investigation');
      }

      setShowEditModal(false);
      setEditInvestigation(null);
      fetchInvestigations();
    } catch (err) {
      alert('Error updating investigation: ' + err.message);
    }
  };

  const deleteInvestigation = async (id) => {
    try {
      const response = await fetch(`/api/v1/investigations/${id}`, {
        method: 'DELETE',
        headers: {
          'Authorization': 'Bearer ' + token
        }
      });

      if (!response.ok) {
        throw new Error('Failed to delete investigation');
      }

      setShowDeleteConfirm(null);
      fetchInvestigations();
    } catch (err) {
      alert('Error deleting investigation: ' + err.message);
    }
  };

  const viewInvestigation = async (id) => {
    try {
      const response = await fetch(`/api/v1/investigations/${id}`, {
        headers: {
          'Authorization': 'Bearer ' + token
        }
      });

      if (!response.ok) {
        throw new Error('Failed to fetch investigation details');
      }

      const data = await response.json();
      setSelectedInvestigation(data);
    } catch (err) {
      alert('Error loading investigation: ' + err.message);
    }
  };

  const openEditModal = (investigation) => {
    setEditInvestigation({
      id: investigation.id,
      title: investigation.title,
      description: investigation.description || '',
      status: investigation.status,
      priority: investigation.priority
    });
    setShowEditModal(true);
  };

  const getStatusBadgeClass = (status) => {
    const statusMap = {
      'open': 'status-open',
      'in_progress': 'status-in-progress',
      'pending_info': 'status-pending',
      'resolved': 'status-resolved',
      'closed': 'status-closed'
    };
    return statusMap[status] || 'status-open';
  };

  const getPriorityBadgeClass = (priority) => {
    const priorityMap = {
      'critical': 'priority-critical',
      'high': 'priority-high',
      'medium': 'priority-medium',
      'low': 'priority-low'
    };
    return priorityMap[priority] || 'priority-medium';
  };

  const formatStatus = (status) => {
    return status.replace('_', ' ').replace(/\b\w/g, l => l.toUpperCase());
  };

  const formatDate = (dateString) => {
    const date = new Date(dateString);
    return date.toLocaleString('en-US', {
      month: 'short',
      day: 'numeric',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit'
    });
  };

  const filteredInvestigations = investigations.filter(inv =>
    inv.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
    (inv.description && inv.description.toLowerCase().includes(searchQuery.toLowerCase()))
  );

  if (loading) {
    return (
      <div className="investigations-container">
        <div className="loading-message">Loading investigations...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="investigations-container">
        <div className="error-message">
          Error: {error}
          <button className="retry-button" onClick={fetchInvestigations}>
            Retry
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="investigations-container">
      <div className="investigations-header">
        <div className="header-info">
          <h2 className="investigations-title">Security Investigations</h2>
          <p className="investigations-subtitle">
            Track and manage security incident investigations
          </p>
        </div>
        <div className="header-actions">
          <input
            type="text"
            className="search-input"
            placeholder="Search investigations..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
          <select
            className="status-filter"
            value={filterStatus}
            onChange={(e) => setFilterStatus(e.target.value)}
          >
            <option value="all">All Status</option>
            <option value="open">Open</option>
            <option value="in_progress">In Progress</option>
            <option value="pending_info">Pending Info</option>
            <option value="resolved">Resolved</option>
            <option value="closed">Closed</option>
          </select>
          <button className="create-button" onClick={() => setShowCreateModal(true)}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <line x1="12" y1="5" x2="12" y2="19"></line>
              <line x1="5" y1="12" x2="19" y2="12"></line>
            </svg>
            New Investigation
          </button>
          <button className="refresh-button" onClick={fetchInvestigations}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <polyline points="23 4 23 10 17 10"></polyline>
              <polyline points="1 20 1 14 7 14"></polyline>
              <path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"></path>
            </svg>
            Refresh
          </button>
        </div>
      </div>

      <div className="investigations-stats">
        <div className="stat-card">
          <div className="stat-label">Total</div>
          <div className="stat-value">{filteredInvestigations.length}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Open</div>
          <div className="stat-value stat-open">
            {filteredInvestigations.filter(i => i.status === 'open').length}
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">In Progress</div>
          <div className="stat-value stat-in-progress">
            {filteredInvestigations.filter(i => i.status === 'in_progress').length}
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Resolved</div>
          <div className="stat-value stat-resolved">
            {filteredInvestigations.filter(i => i.status === 'resolved').length}
          </div>
        </div>
      </div>

      {filteredInvestigations.length === 0 ? (
        <div className="no-investigations">
          <svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" className="no-investigations-icon">
            <circle cx="11" cy="11" r="8"></circle>
            <path d="m21 21-4.35-4.35"></path>
          </svg>
          <h3>No investigations found</h3>
          <p>{searchQuery ? 'No investigations match your search criteria' : 'No investigations match your current filter criteria'}</p>
          <button className="create-button" onClick={() => setShowCreateModal(true)}>
            Create New Investigation
          </button>
        </div>
      ) : (
        <div className="investigations-table-container">
          <table className="investigations-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Title</th>
                <th>Status</th>
                <th>Priority</th>
                <th>Created</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filteredInvestigations.map((investigation) => (
                <tr key={investigation.id}>
                  <td className="investigation-id">
                    {investigation.id.substring(0, 8)}...
                  </td>
                  <td className="investigation-title">
                    <div className="title-content">
                      <span className="title-text">{investigation.title}</span>
                      {investigation.description && (
                        <span className="title-description">
                          {investigation.description.substring(0, 60)}
                          {investigation.description.length > 60 ? '...' : ''}
                        </span>
                      )}
                    </div>
                  </td>
                  <td>
                    <span className={`status-badge ${getStatusBadgeClass(investigation.status)}`}>
                      {formatStatus(investigation.status)}
                    </span>
                  </td>
                  <td>
                    <span className={`priority-badge ${getPriorityBadgeClass(investigation.priority)}`}>
                      {investigation.priority.toUpperCase()}
                    </span>
                  </td>
                  <td className="investigation-date">
                    {formatDate(investigation.created_at)}
                  </td>
                  <td className="investigation-actions">
                    <button
                      className="action-button view-button"
                      onClick={() => viewInvestigation(investigation.id)}
                      title="View Details"
                    >
                      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                        <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path>
                        <circle cx="12" cy="12" r="3"></circle>
                      </svg>
                    </button>
                    <button
                      className="action-button edit-button"
                      onClick={() => openEditModal(investigation)}
                      title="Edit"
                    >
                      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                        <path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"></path>
                        <path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"></path>
                      </svg>
                    </button>
                    <button
                      className="action-button delete-button"
                      onClick={() => setShowDeleteConfirm(investigation)}
                      title="Delete"
                    >
                      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                        <polyline points="3 6 5 6 21 6"></polyline>
                        <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
                      </svg>
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Create Investigation Modal */}
      {showCreateModal && (
        <div className="modal-overlay" onClick={() => setShowCreateModal(false)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Create New Investigation</h3>
              <button className="modal-close" onClick={() => setShowCreateModal(false)}>
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <line x1="18" y1="6" x2="6" y2="18"></line>
                  <line x1="6" y1="6" x2="18" y2="18"></line>
                </svg>
              </button>
            </div>
            <div className="modal-body">
              <div className="form-group">
                <label htmlFor="inv-title">Title</label>
                <input
                  id="inv-title"
                  type="text"
                  placeholder="Enter investigation title"
                  value={newInvestigation.title}
                  onChange={(e) => setNewInvestigation({...newInvestigation, title: e.target.value})}
                />
              </div>
              <div className="form-group">
                <label htmlFor="inv-desc">Description</label>
                <textarea
                  id="inv-desc"
                  rows="4"
                  placeholder="Enter investigation description"
                  value={newInvestigation.description}
                  onChange={(e) => setNewInvestigation({...newInvestigation, description: e.target.value})}
                />
              </div>
            </div>
            <div className="modal-footer">
              <button className="cancel-button" onClick={() => setShowCreateModal(false)}>Cancel</button>
              <button className="create-button" onClick={createInvestigation}>Create Investigation</button>
            </div>
          </div>
        </div>
      )}

      {/* Edit Investigation Modal */}
      {showEditModal && editInvestigation && (
        <div className="modal-overlay" onClick={() => setShowEditModal(false)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Edit Investigation</h3>
              <button className="modal-close" onClick={() => setShowEditModal(false)}>
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <line x1="18" y1="6" x2="6" y2="18"></line>
                  <line x1="6" y1="6" x2="18" y2="18"></line>
                </svg>
              </button>
            </div>
            <div className="modal-body">
              <div className="form-group">
                <label htmlFor="edit-title">Title</label>
                <input
                  id="edit-title"
                  type="text"
                  placeholder="Enter investigation title"
                  value={editInvestigation.title}
                  onChange={(e) => setEditInvestigation({...editInvestigation, title: e.target.value})}
                />
              </div>
              <div className="form-group">
                <label htmlFor="edit-desc">Description</label>
                <textarea
                  id="edit-desc"
                  rows="4"
                  placeholder="Enter investigation description"
                  value={editInvestigation.description}
                  onChange={(e) => setEditInvestigation({...editInvestigation, description: e.target.value})}
                />
              </div>
              <div className="form-row">
                <div className="form-group">
                  <label htmlFor="edit-status">Status</label>
                  <select
                    id="edit-status"
                    value={editInvestigation.status}
                    onChange={(e) => setEditInvestigation({...editInvestigation, status: e.target.value})}
                  >
                    <option value="open">Open</option>
                    <option value="in_progress">In Progress</option>
                    <option value="pending_info">Pending Info</option>
                    <option value="resolved">Resolved</option>
                    <option value="closed">Closed</option>
                  </select>
                </div>
                <div className="form-group">
                  <label htmlFor="edit-priority">Priority</label>
                  <select
                    id="edit-priority"
                    value={editInvestigation.priority}
                    onChange={(e) => setEditInvestigation({...editInvestigation, priority: e.target.value})}
                  >
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="critical">Critical</option>
                  </select>
                </div>
              </div>
            </div>
            <div className="modal-footer">
              <button className="cancel-button" onClick={() => setShowEditModal(false)}>Cancel</button>
              <button className="create-button" onClick={updateInvestigation}>Save Changes</button>
            </div>
          </div>
        </div>
      )}

      {/* View Investigation Modal */}
      {selectedInvestigation && (
        <div className="modal-overlay" onClick={() => setSelectedInvestigation(null)}>
          <div className="modal-content modal-large" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div>
                <h3>{selectedInvestigation.title}</h3>
                <p className="modal-subtitle">Investigation Details</p>
              </div>
              <button className="modal-close" onClick={() => setSelectedInvestigation(null)}>
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <line x1="18" y1="6" x2="6" y2="18"></line>
                  <line x1="6" y1="6" x2="18" y2="18"></line>
                </svg>
              </button>
            </div>
            <div className="modal-body">
              <div className="detail-grid">
                <div className="detail-item">
                  <label>Investigation ID</label>
                  <span className="detail-value">{selectedInvestigation.id}</span>
                </div>
                <div className="detail-item">
                  <label>Status</label>
                  <span className={`status-badge ${getStatusBadgeClass(selectedInvestigation.status)}`}>
                    {formatStatus(selectedInvestigation.status)}
                  </span>
                </div>
                <div className="detail-item">
                  <label>Priority</label>
                  <span className={`priority-badge ${getPriorityBadgeClass(selectedInvestigation.priority)}`}>
                    {selectedInvestigation.priority.toUpperCase()}
                  </span>
                </div>
                <div className="detail-item">
                  <label>Created</label>
                  <span className="detail-value">{formatDate(selectedInvestigation.created_at)}</span>
                </div>
              </div>

              <div className="detail-section">
                <label>Description</label>
                <p className="detail-text">{selectedInvestigation.description || 'No description provided'}</p>
              </div>

              {selectedInvestigation.findings && (
                <div className="detail-section">
                  <label>Findings</label>
                  <p className="detail-text">{selectedInvestigation.findings}</p>
                </div>
              )}

              {selectedInvestigation.ai_summary && (
                <div className="detail-section">
                  <label>AI Summary</label>
                  <p className="detail-text">{selectedInvestigation.ai_summary}</p>
                </div>
              )}
            </div>
            <div className="modal-footer">
              <button className="cancel-button" onClick={() => setSelectedInvestigation(null)}>Close</button>
              <button className="create-button" onClick={() => {
                openEditModal(selectedInvestigation);
                setSelectedInvestigation(null);
              }}>Edit Investigation</button>
            </div>
          </div>
        </div>
      )}

      {/* Delete Confirmation Modal */}
      {showDeleteConfirm && (
        <div className="modal-overlay" onClick={() => setShowDeleteConfirm(null)}>
          <div className="modal-content modal-small" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Delete Investigation</h3>
              <button className="modal-close" onClick={() => setShowDeleteConfirm(null)}>
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <line x1="18" y1="6" x2="6" y2="18"></line>
                  <line x1="6" y1="6" x2="18" y2="18"></line>
                </svg>
              </button>
            </div>
            <div className="modal-body">
              <p className="delete-warning">
                Are you sure you want to delete this investigation?
              </p>
              <p className="delete-subtitle">
                <strong>{showDeleteConfirm.title}</strong>
              </p>
              <p className="delete-info">
                This action cannot be undone.
              </p>
            </div>
            <div className="modal-footer">
              <button className="cancel-button" onClick={() => setShowDeleteConfirm(null)}>Cancel</button>
              <button className="delete-confirm-button" onClick={() => deleteInvestigation(showDeleteConfirm.id)}>
                Delete Investigation
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default InvestigationsList;
