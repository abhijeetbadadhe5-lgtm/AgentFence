import React, { useEffect, useState } from 'react';
import { api, ApprovalInfo } from '../services/api';

const STATUS_BADGE: Record<ApprovalInfo['status'], string> = {
  pending: 'badge-warn',
  approved: 'badge-allow',
  used: 'badge-info',
  denied: 'badge-deny',
  expired: 'badge-deny',
};

export default function ApprovalsPage() {
  const [approvals, setApprovals] = useState<ApprovalInfo[]>([]);
  const [filter, setFilter] = useState<'pending' | 'all'>('pending');
  const [message, setMessage] = useState<string | null>(null);

  const load = async () => {
    try {
      const data = await api.getApprovals(filter === 'pending' ? 'pending' : undefined);
      setApprovals(data);
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    load();
    const timer = window.setInterval(load, 5000);
    return () => window.clearInterval(timer);
  }, [filter]);

  const decide = async (id: string, approve: boolean) => {
    const res = await api.decideApproval(id, approve);
    setMessage(res.error ? `Could not update ${id}: ${res.error}` : `${id} ${approve ? 'approved' : 'denied'}.`);
    load();
  };

  return (
    <div>
      <div className="card-panel" style={{ borderLeft: '4px solid var(--accent-cyan)' }}>
        <h3 className="card-title">Human approval for high-risk tools</h3>
        <p style={{ fontSize: '12px', color: 'var(--text-muted)', marginBottom: '14px' }}>
          A high-risk call is held here after policy and delegation have passed. Approving lets that one
          exact call run once. It expires after 30 minutes. Approving does not change policy.
        </p>
        <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
          <button className={`btn ${filter === 'pending' ? 'btn-primary' : 'btn-secondary'}`}
                  onClick={() => setFilter('pending')}>Pending</button>
          <button className={`btn ${filter === 'all' ? 'btn-primary' : 'btn-secondary'}`}
                  onClick={() => setFilter('all')}>All</button>
          {message && <span style={{ fontSize: '12px', color: 'var(--text-muted)', marginLeft: '8px' }}>{message}</span>}
        </div>
      </div>

      <div className="card-panel">
        <table className="data-table">
          <thead>
            <tr>
              <th>Request</th>
              <th>Tool</th>
              <th>Requested by</th>
              <th>Arguments (SHA-256)</th>
              <th>Requested</th>
              <th>Status</th>
              <th>Decision</th>
            </tr>
          </thead>
          <tbody>
            {approvals.length === 0 && (
              <tr>
                <td colSpan={7} style={{ color: 'var(--text-muted)' }}>
                  {filter === 'pending' ? 'No calls are waiting for approval.' : 'No approval requests yet.'}
                </td>
              </tr>
            )}
            {approvals.map((a) => (
              <tr key={a.id}>
                <td><code>{a.id}</code></td>
                <td>{a.tool_name}</td>
                <td>{a.principal_id}</td>
                <td><code title={a.arguments_digest}>{a.arguments_digest.slice(0, 12)}…</code></td>
                <td>{a.requested_at ? new Date(a.requested_at).toLocaleTimeString() : '—'}</td>
                <td><span className={`badge ${STATUS_BADGE[a.status]}`}>{a.status}</span></td>
                <td>
                  {a.status === 'pending' ? (
                    <div style={{ display: 'flex', gap: '6px' }}>
                      <button className="btn btn-primary" style={{ padding: '3px 8px', fontSize: '11px' }}
                              onClick={() => decide(a.id, true)}>Approve</button>
                      <button className="btn btn-secondary" style={{ padding: '3px 8px', fontSize: '11px' }}
                              onClick={() => decide(a.id, false)}>Deny</button>
                    </div>
                  ) : (
                    <span style={{ color: 'var(--text-muted)', fontSize: '12px' }}>
                      {a.decided_by ? `by ${a.decided_by}` : '—'}
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
